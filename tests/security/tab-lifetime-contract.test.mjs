// SPDX-License-Identifier: MPL-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
const browser = await readFile('apps/desktop/BrowserWindow.xaml.cs', 'utf8');
const tabs = await readFile('apps/desktop/BrowserWindow.Tabs.cs', 'utf8');
const motion = await readFile('apps/desktop/BrowserWindow.Motion.cs', 'utf8');
const webView2 = await readFile('apps/desktop/Engine/WebView2BrowserEngine.cs', 'utf8');

test('WebView2 synchronously applies shared navigation policy before loading a new tab', () => {
    const open = browser.slice(browser.indexOf('private async Task<BrowserTab?> OpenTab'),
        browser.indexOf('// ── Engine events'));
    assert.match(open, /await engineView\.InitializeAsync\(\);[\s\S]*?engineView\.NavigationStarting \+= \(_, args\) => tab\.Owner\.OnNavigationStarting\(tab, args\);[\s\S]*?ConfigureWebView2Tab\(tab\);[\s\S]*?engineView\.Navigate\(url\)/);
    assert.match(webView2, /var navigation = new EngineNavigationStartingEventArgs\(args\.Uri, args\.NavigationId, args\.IsRedirected\)\s*\{\s*Cancel = args\.Cancel,\s*\};\s*NavigationStarting\?\.Invoke\(this, navigation\);\s*args\.Cancel = navigation\.Cancel;/);
});
test('closing tab invalidates engine events and native actions before animation', () => {
    assert.match(browser, /private bool AcceptTabEvents\(BrowserTab tab\) => !closing && !tab\.Closing && !session\.IsEnding && !session\.EngineLost &&\s*ReferenceEquals\(tab\.Owner, this\)/);
    assert.match(browser, /OnNavigationStarting\(BrowserTab tab,[^\n]+\n\s*\{\s*if \(!AcceptTabEvents\(tab\)\) \{ args\.Cancel = true; return; \}/);
    assert.match(browser, /OnDownloadStarting\(BrowserTab tab,[^\n]+\n\s*\{\s*if \(!AcceptTabEvents\(tab\)\) \{ args\.Cancel = true; args\.Handled = true; return; \}/);
    const close = browser.slice(browser.indexOf('private async Task CloseTabAsync'), browser.indexOf('private void TabChanged'));
    assert.match(close, /tab\.Closing = true;\s*tab\.NavigationEpoch\+\+;[\s\S]*?ClearManagement\(tab\);[\s\S]*?await AnimateTabClose\(item\)/);
    assert.match(tabs, /item\.Tag is BrowserTab \{ Closing: false \} tab && tab\.Owner == this/);
    assert.match(motion, /finally \{ closingTabs\.Remove\(item\); \}/);
});
test('popup handoff requires the original live opener and navigation epoch', () => {
    const popup = browser.slice(browser.indexOf('private async Task OnNewWindowRequested'), browser.indexOf('private void UpdateAudio'));
    assert.match(popup, /long epoch = opener\.NavigationEpoch;[\s\S]*?await OpenTab\([\s\S]*?if \(CanUseTab\(opener\.Item\) && opener\.NavigationEpoch == epoch && CanUseTab\(popup\.Item\)\)\s*attached = args\.TryAttach\(popup\.EngineView\);/);
    assert.match(popup, /finally\s*\{\s*if \(!attached && !closing && CanUseTab\(popup\.Item\)\)\s*await CloseTabAsync\(popup\.Item\);/);
    assert.match(popup, /if \(CanUseTab\(tab\.Item\) && tab\.NavigationEpoch == epoch\) CloseTab\(tab\.Item\);/);
});


const session = await readFile('apps/desktop/BrowserSession.cs', 'utf8');
test('tab transfer keeps source alive until adoption and defers intermediate snapshots', () => {
    const transfer = tabs.slice(tabs.indexOf('private bool TransferTabTo'), tabs.indexOf('private void AttachTab'));
    assert.match(transfer, /session\.TabTransferDepth\+\+;[\s\S]*?DetachTab\(item\);[\s\S]*?target\.AttachTab\(item, index\);\s*if \(Tabs\.Items\.Count == 0\) Close\(\)/);
    assert.match(transfer, /catch \(Exception error\) when \(RecoverableFailure\.Is\(error\)\)[\s\S]*?tab\.Owner = this;[\s\S]*?Pages\.Children\.Add\(tab\.EngineView\.Element\)[\s\S]*?Tabs\.Items\.Insert\(TabInsertionIndex\(tab\.Pinned, originalIndex\), item\)/);
    assert.match(transfer, /finally\s*\{\s*session\.TabTransferDepth--;\s*SaveSession\(\);/);
    const detach = transfer.slice(transfer.indexOf('private void DetachTab'));
    assert.doesNotMatch(detach, /\b(?:Close|SaveTabs|SaveSession)\(\)/);
    const save = session.slice(session.indexOf('internal bool Save()'), session.indexOf('private bool CaptureOpenTabs()'));
    assert.match(save, /if \(IsPrivate \|\| IsEnding \|\| TabTransferDepth != 0 \|\| persistentStatePath is null\) return false;/);
    assert.match(save, /if \(!CaptureOpenTabs\(\) \|\| IsEnding\) return false;\s*Data\.Save\(persistentStatePath\);/);
});
test('a new window initializes before it adopts the tab and saves the completed layout', () => {
    const move = tabs.slice(tabs.indexOf('private BrowserWindow MoveTabToNewWindow'), tabs.indexOf('private static void DragWindowThenMerge'));
    assert.doesNotMatch(move, /DetachTab\(/);
    assert.match(move, /OpenWindow\(\[\], 0, cascade: true, adopt: item/);
    assert.match(browser, /adoptionSource = \(adopt\?\.Tag as BrowserTab\)\?\.Owner;/);
    assert.match(browser, /await session\.EngineHost\.InitializeAsync[\s\S]*?adoptionSource\.TransferTabTo\(adopted, this, 0, initializingTarget: true\)/);
    assert.match(browser, /restoring = false;\s*if \(adopted is not null\) SaveSession\(\);/);
});


const search = await readFile('apps/desktop/BrowserWindow.Search.cs', 'utf8');
const searchPolicy = await readFile('apps/desktop/SearchPolicy.cs', 'utf8');
test('address bar resolves explicit searches and rejected addresses before implicit search', () => {
    const resolve = browser.slice(browser.indexOf('internal static Uri? ResolveAddress'), browser.indexOf('private string BuildInternalPage'));
    assert.match(resolve, /AddressInputPolicy\.HasUnsafeCharacters\(input\)[\s\S]*?TryExplicitSearch\(input, searchEngine, out var search\)[\s\S]*?AddressInputPolicy\.TryResolve\(input, out var address\)\) return address;\s*return SearchPolicy\.Search/);
    assert.match(searchPolicy, /AddressInputPolicy\.TryResolve\(query, out var address\) && address is null/);
});
test('local suggestions cannot survive programmatic address or tab context changes', () => {
    assert.match(search, /private void SetAddressText\(string text\)\s*\{\s*CloseAddressSuggestions\(\);/);
    assert.match(search, /suggestionEpoch = tab\.NavigationEpoch;\s*suggestionInput = Address\.Text;/);
    assert.match(search, /CanUseTab\(tab\.Item\) && tab\.NavigationEpoch == suggestionEpoch &&\s*Address\.Text == suggestionInput/);
});


const management = await readFile('apps/desktop/BrowserWindow.Management.cs', 'utf8');
const settings = await readFile('apps/desktop/BrowserWindow.Settings.cs', 'utf8');
test('native management pages reuse pending editors across live windows', () => {
    assert.match(management, /foreach \(var window in session\.Windows\.ToArray\(\)\)[\s\S]*?window\.FindManagementTab\(route\) is \{ CancelManagement: not null \} tab[\s\S]*?window\.Tabs\.SelectedItem = tab\.Item;[\s\S]*?window\.openingManagement\.Contains\(route\)/);
    assert.match(management, /management && tab\.ManagementSurface is null && !tab\.Closing && !closingTabs\.Contains\(item\)/);
});
test('management acceptance is bound to native page, navigation and focus epoch', () => {
    assert.match(management, /bool ContextValid\(\) => Active == tab && tab\.ManagementSurface == page &&\s*tab\.Url == route && tab\.NavigationEpoch == epoch && CanUseTab\(tab\.Item\) && SettingsReady\(\) && IsActive;/);
    assert.match(management, /if \(completion\.Task\.IsCompleted \|\| !ContextValid\(\)\) return;\s*confirmedFocus = managementFocusEpoch;\s*completion\.TrySetResult\(accepted\);/);
    assert.match(management, /accepted = accepted && ContextValid\(\) && confirmedFocus == managementFocusEpoch;/);
    assert.doesNotMatch(management, /await CloseTabAsync\(tab\.Item\)/);
    assert.match(browser, /Deactivated \+= \(_, _\) => managementFocusEpoch\+\+;/);
    assert.match(browser, /private void TabChanged[\s\S]*?managementFocusEpoch\+\+;/);
    assert.match(settings, /source\.NavigationEpoch != epoch \|\| managementFocusEpoch != focus/);
});


const library = await readFile('apps/desktop/LibraryWindow.cs', 'utf8');
const toolbar = await readFile('apps/desktop/BrowserWindow.Toolbar.cs', 'utf8');
test('bookmark and history edits both require the current live native manager', () => {
    assert.match(browser, /bool CanEditLibrary\(\) => SettingsReady\(\) && IsActive &&\s*Active is \{ CancelManagement: not null \} active && active\.Url == internalUrl &&\s*CanUseTab\(active\.Item\) && ReferenceEquals\(editable \? bookmarkLibrary : historyLibrary, dialog\)/);
    assert.match(browser, /data\.BookmarkFolders : null, CanEditLibrary, PublishLibrary/);
    assert.match(library, /bool Commit\(Action change\)\s*\{\s*if \(canEdit\?\.Invoke\(\) != true\) return false;/);
    assert.match(library, /void Open\(\)\s*\{\s*if \(canEdit\?\.Invoke\(\) != true/);
});
test('failed library save restores data and successful save publishes separately', () => {
    assert.match(library, /if \(!LibraryMutation\.TryCommit\(entries, folders, \(\) => canEdit\?\.Invoke\(\) == true, change, save\)\)[\s\S]*?return false;[\s\S]*?published\?\.Invoke\(\);/);
    assert.match(library, /new HashSet<PageEntry>\(targets, ReferenceEqualityComparer\.Instance\);\s*Commit\(\(\) => entries\.RemoveAll\(confirmed\.Contains\)\);/);
    assert.match(toolbar, /private void RefreshHistoryLibraries[\s\S]*?window\.historyLibrary is \{ \} library && !ReferenceEquals\(library, source\)/);
});


test('recent download popup caches only the newest eight stored entries and drops them on lock or close', () => {
    assert.match(toolbar, /var entries = visible \? session\.Vault\.Entries : null;\s*if \(!ReferenceEquals\(popupEntrySource, entries\)\)/);
    assert.match(toolbar, /popupStored = entries is null \? \[\] : entries\.OrderByDescending\(entry => entry\.SavedAt\)\s*\.Take\(8\)/);
    assert.match(toolbar, /private void DownloadPopupClosed[\s\S]*?popupEntrySource = null;\s*popupStored = \[\];/);
    assert.match(toolbar, /DownloadPopupEmpty\.Visibility = visible && rows\.Length == 0/);
    assert.match(toolbar, /items\.Any\(item => item\.IsIndeterminate\)/);
});


const permissions = await readFile('apps/desktop/BrowserWindow.Permissions.cs', 'utf8');
const siteData = await readFile('apps/desktop/BrowserWindow.SiteData.cs', 'utf8');
test('permission grants require the original live tab and selection epoch', () => {
    assert.match(permissions, /args\.SavesInProfile = false;\s*args\.State = CoreWebView2PermissionState\.Deny;\s*if \(session\.IsPrivate\) return;/);
    assert.match(permissions, /!CanUseTab\(tab\.Item\) \|\| Active != tab \|\| !IsActive \|\| tab\.NavigationEpoch != epoch \|\|\s*permissionSelectionEpoch != selectionEpoch/);
    assert.match(permissions, /if \(accepted && PermissionContextMatches\(tab, origin, epoch, selectionEpoch\)/);
    assert.match(permissions, /!SitePermissionPolicy\.ValidRules\(dialog\.Result\.ToList\(\)\)/);
    assert.match(browser, /managementFocusEpoch\+\+;\s*permissionSelectionEpoch\+\+;/);
});
test('site-data commands require original live regular WebView and exclusive selected scope', () => {
    assert.match(siteData, /bool SourceStillValid\(\) => SiteDataReady\(\) && IsActive && Active == source && CanUseTab\(source\.Item\) &&\s*source\.NavigationEpoch == epoch && ReferenceEquals\(source\.View\.CoreWebView2, web\) &&\s*!web\.Profile\.IsInPrivateModeEnabled;/);
    assert.match(siteData, /SiteDataPolicy\.Summarize\(await reader\.GetCookieDomainsAsync\(\)\);\s*if \(!SourceStillValid\(\) \|\| permissionSelectionEpoch != selectionEpoch/);
    assert.match(siteData, /!SourceStillValid\(\) \|\| session\.ActiveDownloads\.Count != 0 \|\| !SiteDataPolicy\.ValidSelection\(selection\)/);
    assert.match(siteData, /bool StillAuthorized\(\) => SourceStillValid\(\) && permissionSelectionEpoch == confirmedSelectionEpoch &&\s*session\.ActiveDownloads\.Count == 0 && capability\.SiteDataSupport == support && support\.Supports\(selection\);/);
    assert.match(siteData, /await writer\.DeleteCookieDomainAsync\(domain, StillAuthorized\);\s*if \(requested is null\) return;/);
});


const passwordUi = await readFile('apps/desktop/BrowserWindow.Passwords.cs', 'utf8');
const loginForm = await readFile('apps/desktop/LoginFormPolicy.cs', 'utf8');
test('login form probe, read and fill are bound to exact original URL in the script', () => {
    assert.match(loginForm, /window !== window\.top \|\| location\.origin !==[\s\S]*?location\.href !== new URL\(\{\{JsonSerializer\.Serialize\(page\)\}\}\)\.href/);
    assert.match(loginForm, /el\.closest\('\[hidden\], \[inert\], \[aria-hidden="true"\]'\)/);
    assert.match(loginForm, /Number\(style\.opacity\) === 0 \|\| style\.contentVisibility === 'hidden'/);
    assert.match(passwordUi, /await forms\.ProbeLoginFormAsync\(origin, page, Current\);\s*if \(!Current\(\)\) return;/);
    assert.match(passwordUi, /await forms\.ReadLoginFormAsync\(origin, page, Current\);\s*if \(!Current\(\)\) return;\s*if \(login is not null && login\.Origin != origin\) return;/);
    assert.match(passwordUi, /bool Current\(\) => PasswordWindowReady\(\) && tab\.Url == page && ReferenceEquals\(ProductLoginForms\(tab\), forms\) &&\s*PermissionContextMatches\(tab, login\.Origin, epoch, selectionEpoch\);\s*if \(!Current\(\)\) return;\s*bool filled = await forms\.FillLoginFormAsync\(login, page, Current\);\s*if \(Current\(\)\)/);
    assert.doesNotMatch(passwordUi, /CoreWebView2|ExecuteScriptAsync|LoginFormPolicy\./);
    assert.doesNotMatch(loginForm, /\.submit\(|\.requestSubmit\(/);
});


test('login fill uses double-dollar raw interpolation for JavaScript braces', () => {
    assert.match(loginForm, /Script\(login\.Origin, page, \$\$"""/);
    assert.match(loginForm, /set\.call\(pass, \{\{JsonSerializer\.Serialize\(login\.Password\)\}\}\);/);
});


test('deferred keyboard commands preserve the original page and leave composition keys alone', () => {
    assert.match(tabs, /IsCompositionKey\(Key key\) => key is Key\.ImeProcessed or Key\.DeadCharProcessed/);
    assert.match(tabs, /if \(IsCompositionKey\(key\)\) return;/);
    assert.match(tabs, /if \(!windowCommand && \(managementFocusEpoch != originalFocus \|\| Active != originalTab \|\|[\s\S]*?originalTab\.NavigationEpoch != originalEpoch\)\)\) return;/);
    assert.match(tabs, /CloseTab\(originalTab\.Item\)/);
    assert.match(browser, /private void AddressKeyDown[\s\S]*?if \(args\.Handled \|\| IsCompositionKey\(args\.Key\)\) return;[\s\S]*?if \(args\.IsRepeat\) return;\s*SubmitAddress/);
});
test('page find ignores old requests after tab, query or navigation changes', () => {
    assert.match(browser, /long request = \+\+findRequestEpoch;/);
    assert.match(browser, /bool Current\(\) => request == findRequestEpoch && IsActive && Active == tab && CanUseTab\(tab\.Item\) &&\s*tab\.NavigationEpoch == navigation && permissionSelectionEpoch == selection && FindText\.Text == query;/);
    assert.match(browser, /bool\? result = await tab\.EngineView\.FindTextAsync\(query, backwards\);\s*if \(Current\(\)\) Status\.Text = result switch\s*\{\s*true => "일치하는 텍스트를 찾았습니다\."/);
    assert.match(browser, /private void FindCloseClick[\s\S]*?findRequestEpoch\+\+;\s*ShowFindBar\(false\);/);
});


const networkUi = await readFile('apps/desktop/BrowserWindow.Network.cs', 'utf8');
const threatsUi = await readFile('apps/desktop/BrowserWindow.Threats.cs', 'utf8');
test('navigation completion and deferred protection actions are scoped to the live navigation', () => {
    assert.match(browser, /if \(!AcceptTabEvents\(tab\) \|\| tab\.NavigationId != args\.NavigationId\) return;/);
    assert.match(browser, /if \(tab\.NavigationId != args\.NavigationId\)[\s\S]*?tab\.ExpectedUpgrade = null;\s*tab\.NavigationId = args\.NavigationId;/);
    assert.match(browser, /if \(tab\.UpgradedFrom is \{ \} plain && tab\.ExpectedUpgrade is null\)/);
    assert.match(networkUi, /private void QueueNavigationAction[\s\S]*?long epoch = tab\.NavigationEpoch;[\s\S]*?if \(!CanUseTab\(tab\.Item\) \|\| tab\.NavigationEpoch != epoch\) return;/);
    assert.match(networkUi, /tab\.ExpectedUpgrade = secure;\s*QueueNavigationAction\(tab,/);
    assert.match(threatsUi, /QueueNavigationAction\(tab, \(\) => ShowThreatWarning/);
    assert.match(networkUi, /PendingHttp: \{ \} plain \} tab \|\| !CanUseTab\(tab\.Item\)/);
    assert.match(threatsUi, /PendingThreat: \{ \} blocked \} tab \|\| !CanUseTab\(tab\.Item\)/);
});


test('tab visuals, focus and native management visibility use the shared engine element', () => {
    const open = browser.slice(browser.indexOf('private async Task<BrowserTab?> OpenTab'), browser.indexOf('// ── Engine events'));
    assert.match(open, /if \(session\.EngineHost is not WebView2BrowserEngine\)\s*throw new InvalidOperationException[\s\S]*?var element = engineView\.Element;\s*[\s\S]*?Pages\.Children\.Add\(element\)/);
    assert.match(browser, /Pages\.Children\.Remove\(tab\.EngineView\.Element\);\s*tab\.EngineView\.Dispose\(\)/);
    assert.match(browser, /tab\.EngineView\.Element\.Visibility = Visibility\.Visible;\s*tab\.EngineView\.Element\.Focus\(\);\s*tab\.EngineView\.Navigate\(/);
    assert.match(tabs, /Pages\.Children\.Remove\(tab\.EngineView\.Element\)/);
    assert.match(tabs, /Pages\.Children\.Add\(tab\.EngineView\.Element\)/);
    assert.match(tabs, /EngineView\.Element\.Visibility =/);
    assert.match(management, /tab\.EngineView\.Element\.Visibility = selected && !management/);
    for (const source of [browser, tabs, management])
        assert.doesNotMatch(source, /Pages\.Children\.(?:Add|Remove|Contains)\(tab\.View\)|tab\.View\.(?:Visibility|Focus\b)/);
});


const webView2Window = await readFile('apps/desktop/BrowserWindow.WebView2.cs', 'utf8');
const cefView = await readFile('apps/cef-smoke/wpf/CefDevelopmentEngine.cs', 'utf8');
test('page metadata and history availability route through the live engine view', () => {
    assert.match(browser, /engineView\.SourceChanged \+= \(_, _\) => tab\.Owner\.OnSourceChanged\(tab\);/);
    assert.match(browser, /engineView\.TitleChanged \+= \(_, _\) => tab\.Owner\.OnTitleChanged\(tab\);/);
    assert.match(browser, /engineView\.HistoryChanged \+= \(_, _\) => tab\.Owner\.OnHistoryChanged\(tab\);/);
    assert.match(browser, /if \(!AcceptTabEvents\(tab\) \|\| IsInternalUrl\(tab\.Url\)\) return;\s*tab\.Url = tab\.EngineView\.Source;/);
    assert.match(browser, /if \(AcceptTabEvents\(tab\) && Active == tab\) UpdateNavigationButtons\(\);/);
    assert.match(browser, /string title = tab\.EngineView\.DocumentTitle;/);
    assert.doesNotMatch(webView2Window, /web\.(?:SourceChanged|DocumentTitleChanged|HistoryChanged) \+=/);
    assert.match(webView2, /core\.SourceChanged \+= OnSourceChanged;/);
    assert.match(webView2, /core\.DocumentTitleChanged \+= OnTitleChanged;/);
    assert.match(webView2, /core\.HistoryChanged \+= OnHistoryChanged;/);
    const dispose = webView2.slice(webView2.indexOf('public void Dispose()'));
    assert.match(dispose, /core\.SourceChanged -= OnSourceChanged;[\s\S]*?core\.DocumentTitleChanged -= OnTitleChanged;[\s\S]*?core\.HistoryChanged -= OnHistoryChanged;/);
    assert.match(cefView, /DestroyWindowCore[\s\S]*?VeilCefDetachCallbacks\(NativeHandle, window\.Handle\);[\s\S]*?DestroyWindow\(window\.Handle\)/);
});


test('tab audio and favicon data use the engine boundary without external icon fetches', () => {
    assert.match(browser, /engineView\.FaviconChanged \+= async \(_, _\) => await tab\.Owner\.UpdateFavicon\(tab\);/);
    assert.match(browser, /engineView\.AudioStateChanged \+= \(_, _\) => tab\.Owner\.UpdateAudio\(tab\);/);
    assert.match(browser, /AcceptTabEvents\(tab\) && tab\.EngineView\.IsMuted is \{ \} muted\)\s*tab\.EngineView\.SetMuted\(!muted\)/);
    assert.match(motion, /long epoch = tab\.NavigationEpoch;\s*long request = \+\+tab\.FaviconRequest;[\s\S]*?await tab\.EngineView\.GetFaviconPngAsync\(\)[\s\S]*?if \(!AcceptTabEvents\(tab\) \|\| tab\.NavigationEpoch != epoch \|\| tab\.FaviconRequest != request\) return;/);
    assert.doesNotMatch(webView2Window, /web\.(?:FaviconChanged|IsMutedChanged|IsDocumentPlayingAudioChanged) \+=/);
    assert.match(webView2, /await core\.GetFaviconAsync\(CoreWebView2FaviconImageFormat\.Png\)/);
    assert.match(cefView, /IsDocumentPlayingAudio => null;/);
    assert.match(cefView, /GetFaviconPngAsync\(\) => Task\.FromResult<Stream\?>\(null\)/);
    assert.match(cefView, /VeilCefSetMuted\(NativeHandle, muted \? 1 : 0\);/);
});


test('process failure distinguishes page loss from shared session shutdown', () => {
    assert.match(browser, /engineView\.ProcessFailed \+= \(_, args\) => tab\.Owner\.OnProcessFailed\(tab, args\);/);
    assert.doesNotMatch(webView2Window, /web\.ProcessFailed \+=/);
    assert.match(webView2, /args\.ProcessFailedKind == CoreWebView2ProcessFailedKind\.BrowserProcessExited\s*\? EngineFailureScope\.BrowserSession : EngineFailureScope\.PageOrChildProcess/);
    assert.match(webView2, /core\.ProcessFailed \+= OnProcessFailed;/);
    assert.match(webView2.slice(webView2.indexOf('public void Dispose()')), /core\.ProcessFailed -= OnProcessFailed;/);
    const failed = browser.slice(browser.indexOf('private void OnProcessFailed'), browser.indexOf('private void OnDownloadStarting'));
    assert.match(failed, /if \(args\.Scope != EngineFailureScope\.BrowserSession\)[\s\S]*?AcceptTabEvents\(tab\) && Active == tab[\s\S]*?return;[\s\S]*?if \(closing \|\| session\.EngineLost\) return;\s*session\.EngineLost = true;/);
    assert.match(failed, /session\.EngineLost = true;[\s\S]*?session\.MainSession\.Save\(\)[\s\S]*?session\.IsEnding = true;[\s\S]*?session\.AllWindows\.ToList\(\)\) window\.Close\(\);/);
    assert.match(cefView, /new EngineProcessFailedEventArgs\(EngineFailureScope\.PageOrChildProcess, code\)/);
    assert.match(cefView, /DestroyWindowCore[\s\S]*?VeilCefDetachCallbacks\(NativeHandle, window\.Handle\);[\s\S]*?DestroyWindow\(window\.Handle\)/);
});


const engineContract = await readFile('apps/desktop/Engine/IBrowserEngine.cs', 'utf8');
const cefNative = await readFile('apps/cef-smoke/wpf.cc', 'utf8');
test('popup adoption is one-shot, same-engine and profile-bound; CEF denies unsupported popups', () => {
    assert.match(webView2, /using var deferral = args\.GetDeferral\(\);\s*args\.Handled = true;/);
    assert.match(webView2, /handler\.GetInvocationList\(\)\.Length != 1/);
    assert.match(webView2, /!ReferenceEquals\(view\.environmentForPopup, environment\)[\s\S]*?!string\.Equals\(view\.privateProfileForPopup, privateProfileName[\s\S]*?args\.NewWindow = destination;/);
    assert.match(webView2, /finally \{ request\.Complete\(\); \}/);
    assert.match(engineContract, /var callback = pending;\s*pending = null;\s*return callback\?\.Invoke\(target\) == true;/);
    assert.doesNotMatch(webView2Window, /web\.(?:NewWindowRequested|WindowCloseRequested) \+=/);
    assert.match(cefNative, /bool OnBeforePopup\([\s\S]*?\+\+state_->popups_blocked;\s*return true;/);
    assert.match(cefView, /NewWindowRequested \{ add \{ \} remove \{ \} \}/);
});


test('page fullscreen is an observed engine state scoped to the active live tab', () => {
    assert.match(browser, /engineView\.FullScreenChanged \+= \(_, _\) => tab\.Owner\.OnPageFullScreenChanged\(tab\);/);
    assert.match(browser, /if \(!AcceptTabEvents\(tab\) \|\| Active != tab \|\| IsInternalUrl\(tab\.Url\)\) return;\s*if \(tab\.EngineView\.IsPageFullScreen is \{ \} pageFullScreen\)\s*SetFullScreen\(pageFullScreen, page: true\);/);
    assert.match(browser, /fullScreen && fullScreenFromPage && Active\?\.EngineView\.IsPageFullScreen != true/);
    assert.doesNotMatch(webView2Window, /web\.ContainsFullScreenElementChanged \+=/);
    assert.match(webView2, /core\.ContainsFullScreenElementChanged \+= OnFullScreenChanged;/);
    assert.match(webView2.slice(webView2.indexOf('public void Dispose()')), /core\.ContainsFullScreenElementChanged -= OnFullScreenChanged;/);
    assert.match(cefNative, /void OnFullscreenModeChange\([\s\S]*?state_->page_fullscreen = fullscreen;\s*if \(state_->page_state_changed\) state_->page_state_changed\(4\);/);
    assert.match(cefView, /case 4: FullScreenChanged\?\.Invoke\(this, EventArgs\.Empty\); break;/);
});


test('navigation errors retain their native engine domain and never reinterpret CEF as WebView2', () => {
    assert.match(engineContract, /enum EngineErrorDomain \{ WebView2, Cef \}/);
    assert.match(engineContract, /Error => IsSuccess \|\| IsCanceled \? null : NativeResult;/);
    assert.match(webView2, /new EngineNavigationError\(EngineErrorDomain\.WebView2, \(int\)args\.WebErrorStatus,\s*args\.WebErrorStatus\.ToString\(\)\)/);
    assert.match(cefView, /new EngineNavigationError\(EngineErrorDomain\.Cef, code,/);
    assert.match(browser, /var errorStatus = args\.Error;\s*tab\.LastNavigationError = errorStatus;/);
    assert.doesNotMatch(browser, /\(CoreWebView2WebErrorStatus\)args\.NativeErrorCode/);
    assert.match(browser, /if \(tab\.UpgradedFrom is \{ \} plain && tab\.ExpectedUpgrade is null\)[\s\S]*?if \(!args\.IsSuccess\)\s*\{\s*ShowHttpsWarning/);
});


test('hard reload and find use narrow engine operations with stale result guards', () => {
    const hardReload = browser.slice(browser.indexOf('private async void HardReload()'), browser.indexOf('private void StopLoading()'));
    assert.match(hardReload, /await tab\.EngineView\.ReloadIgnoringCacheAsync\(\)/);
    assert.match(hardReload, /bool Current\(\) => Active == tab && CanUseTab\(tab\.Item\) &&\s*tab\.NavigationEpoch == navigation && permissionSelectionEpoch == selection;/);
    assert.match(hardReload, /if \(!Current\(\)\) return;\s*try \{ tab\.EngineView\.Reload\(\); \}/);
    assert.doesNotMatch(hardReload, /CoreWebView2|CallDevToolsProtocolMethodAsync/);
    assert.match(webView2, /CallDevToolsProtocolMethodAsync\("Page\.reload", "\{\\"ignoreCache\\":true\}"\)/);
    assert.match(webView2, /JsonSerializer\.Serialize\(query\)[\s\S]*?Core\.ExecuteScriptAsync\(\$"window\.find\(\{text\}, false, \{reverse\}, true\)"\)/);
    assert.match(cefView, /RequireView\(\);\s*InvalidateFixtureLoginContext\(\);\s*CefNative\.VeilCefReloadIgnoringCache\(NativeHandle\)/);
    assert.match(cefNative, /VeilCefReloadIgnoringCache\(uint64_t id\) \{\s*if \(const auto state = LookupView\(id\)\) state->InvalidateLoginProbe\(\);\s*const auto browser = LookupBrowser\(id\);\s*if \(browser\) browser->ReloadIgnoreCache\(\);/);
    assert.match(cefView, /public async Task<bool\?> FindTextAsync\(string query, bool backwards\)/);
    assert.match(browser, /null => "현재 엔진에서는 페이지 검색을 지원하지 않습니다."/);
});


test('CEF client owns view metadata and callback registration as one lifetime', () => {
    assert.match(cefNative, /struct ViewState \{[\s\S]*?const HWND parent;[\s\S]*?std::wstring title;[\s\S]*?std::wstring page_source[\s\S]*?BeforeBrowse before_browse;/);
    assert.match(cefNative, /explicit Client\(std::shared_ptr<ViewState> state\) : state_\(std::move\(state\)\)/);
    assert.match(cefNative, /if \(views\.size\(\) >= ViewLimit\(\) \|\| !parent \|\| !starting \|\| !completed \|\| !changed \|\| !failed \|\|[\s\S]*?\)\s*return 0;/);
    assert.match(cefNative, /if \(!created \|\| entry == views\.end\(\) \|\| entry->second\.state != state\) \{\s*RemoveView\(state\);\s*return 0;/);
    assert.match(cefNative, /void VeilCefDetachCallbacks\(uint64_t id, HWND parent\) \{\s*const auto state = LookupView\(id\);\s*if \(state && state->parent == parent\) \{\s*state->closing = true;\s*state->DetachCallbacks\(\);\s*if \(state->owned_transfer\) state->owned_transfer->Cancel\(\);/);
    assert.match(cefNative, /void OnBeforeClose\([\s\S]*?RemoveView\(state_\);/);
    assert.match(cefView, /VeilCefOpen\(hwnd, onStarting, onCompleted, onPageStateChanged, onRenderProcessFailed\)/);
    assert.doesNotMatch(cefView, /VeilCefSet(?:NavigationCallbacks|PageStateCallback|RenderProcessFailedCallback)/);
});


test('CEF view operations require a nonzero matching monotonic identity', () => {
    assert.match(cefNative, /LookupView\(uint64_t id\) \{\s*const auto entry = views\.find\(id\);\s*return entry == views\.end\(\) \? nullptr : entry->second\.state;/);
    assert.match(cefNative, /std::make_shared<ViewState>\(\+\+last_view_id, parent,/);
    assert.match(cefNative, /return state->id;/);
    assert.match(cefNative, /VeilCefResize\(uint64_t id, HWND parent\)[\s\S]*?state->parent == parent && browser/);
    assert.match(cefView, /NativeHandle = CefNative\.VeilCefOpen\(hwnd,/);
    assert.match(cefView, /VeilCefDetachCallbacks\(NativeHandle, window\.Handle\);\s*NativeHandle = 0;/);
    for (const name of ['Navigate','GoBack','GoForward','Reload','ReloadIgnoringCache','Stop']) {
        assert.match(cefNative, new RegExp('VeilCef' + name + '\\(uint64_t id[^)]*\\) \\{\\s*if \\(const auto state = LookupView\\(id\\)\\) state->InvalidateLoginProbe\\(\\);\\s*const auto browser = LookupBrowser\\(id\\);'));
    }
    for (const name of ['SetMuted','SetZoomLevel','TryClose','StartOwnedAttachment','ClickFixtureAttachment']) {
        assert.match(cefNative, new RegExp('VeilCef' + name + '\\(uint64_t id[^)]*\\) \\{\\s*const auto browser = LookupBrowser\\(id\\);'));
    }
});


test('CEF native registry reserves identities before creation and erases only the matching view', () => {
    assert.match(cefNative, /std::unordered_map<uint64_t, ViewEntry> views;/);
    assert.match(cefNative, /constexpr unsigned kDevelopmentViewLimit = 1;/);
    assert.match(cefNative, /views\.emplace\(state->id, ViewEntry\{state, nullptr\}\);[\s\S]*?CreateBrowserSync\([\s\S]*?const auto entry = views\.find\(state->id\);[\s\S]*?entry->second\.browser = created;/);
    assert.match(cefNative, /void RemoveView\(const std::shared_ptr<ViewState>& state\) \{\s*state->DetachCallbacks\(\);\s*const auto entry = views\.find\(state->id\);\s*if \(entry != views\.end\(\) && entry->second\.state == state\)\s*views\.erase\(entry\);/);
    assert.match(cefNative, /LookupBrowser\(uint64_t id\) \{\s*const auto entry = views\.find\(id\);\s*return entry == views\.end\(\) \? nullptr : entry->second\.browser;/);
    assert.doesNotMatch(cefNative, /CefRefPtr<CefBrowser> active_browser;|std::shared_ptr<ViewState> active_view;/);
});


test('CEF fixture observations and attachment handoff are scoped to the originating view', () => {
    assert.match(cefNative, /struct ViewState \{[\s\S]*?std::atomic<int> response_matches\{0\};[\s\S]*?std::atomic<int> attachment_filtered_bytes\{-1\};[\s\S]*?CefString armed_page_attachment;/);
    assert.match(cefNative, /FixtureResponseProbe\(std::shared_ptr<ViewState> state, bool attachment\)\s*:\s*state_\(std::move\(state\)\), attachment_\(attachment\)/);
    assert.match(cefNative, /new FixtureResponseProbe\(state_, false\)/);
    assert.match(cefNative, /new FixtureResponseProbe\(state_, true\)/);
    assert.match(cefNative, /state_->response_matches\.store/);
    assert.match(cefNative, /state_->attachment_filtered_bytes\.store/);
    assert.match(cefNative, /fixture_enabled && !state_->armed_page_attachment\.empty\(\) && url == state_->armed_page_attachment/);
    assert.match(cefNative, /if \(!state->page_attachment_intercepted \|\| url != state->armed_page_attachment \|\|\s*frame->GetURL\(\) != state->armed_attachment_source\) return 0;\s*state->page_attachment_intercepted = false;\s*state->armed_page_attachment\.clear\(\);\s*state->armed_attachment_source\.clear\(\);/);
    for (const name of ['PopupsBlocked','DownloadsBlocked','BlobDownloadsBlocked','PermissionsDenied','MediaPermissionsDenied','ResponseMatches','AttachmentFilteredBytes','PageAttachmentIntercepted']) {
        assert.match(cefNative, new RegExp('VeilCef' + name + '\\(uint64_t id\\) \\{\\s*const auto state = LookupView\\(id\\);'));
        assert.match(cefView, new RegExp('VeilCef' + name + '\\(ulong id\\)'));
    }
    assert.match(cefNative, /constexpr unsigned kDevelopmentViewLimit = 1;/);
});


test('owned download requests have per-transfer lifetime and cancel before releasing callbacks', () => {
    assert.match(cefNative, /struct OwnedTransfer \{[\s\S]*?void Cancel\(\) \{\s*if \(!active\) return;\s*active = false;\s*canceled = true;\s*result = -1;\s*chunk = nullptr;\s*const auto pending = request;\s*request = nullptr;\s*if \(pending\) pending->Cancel\(\);/);
    assert.match(cefNative, /const std::weak_ptr<OwnedTransfer> transfer_;/);
    assert.match(cefNative, /void OnRequestComplete\([\s\S]*?const auto transfer = transfer_\.lock\(\);\s*if \(!transfer \|\| !transfer->active\) return;/);
    assert.match(cefNative, /void OnDownloadData\([\s\S]*?if \(!transfer->active \|\| !transfer->chunk\) return;[\s\S]*?if \(!transfer->active\) return;/);
    assert.match(cefNative, /state->owned_transfer = transfer;[\s\S]*?new OwnedAttachmentClient\(transfer\)/);
    assert.match(cefNative, /if \(state->owned_transfer\) state->owned_transfer->Cancel\(\);/);
    assert.match(cefNative, /VeilCefOwnedAttachmentResult\(uint64_t id\)[\s\S]*?state->owned_transfer->result/);
    assert.match(cefNative, /VeilCefCancelOwnedAttachment\(uint64_t id\)[\s\S]*?state->owned_transfer->Cancel\(\)/);
    assert.doesNotMatch(cefNative, /OwnedChunk owned_chunk|CefRefPtr<CefURLRequest> owned_request/);
});


test('CEF close is scoped to a view and host shutdown waits for the native registry', () => {
    assert.match(cefNative, /VeilCefClosed\(uint64_t id\) \{ return LookupView\(id\) \? 0 : 1; \}/);
    assert.match(cefNative, /VeilCefLiveViewCount\(\) \{\s*return static_cast<unsigned>\(views\.size\(\)\);/);
    assert.match(cefNative, /void VeilCefDetachCallbacks\([\s\S]*?state->closing = true;\s*state->DetachCallbacks\(\);[\s\S]*?if \(browser && !state->tab_close_ready && !browser->GetHost\(\)->IsReadyToBeClosed\(\)\)\s*browser->GetHost\(\)->CloseBrowser\(true\);/);
    assert.match(cefNative, /bool OnBeforeBrowse\([\s\S]*?if \(state_->closing\) return true;/);
    assert.match(cefNative, /const bool ready = browser->GetHost\(\)->TryCloseBrowser\(\);\s*if \(ready\) state->closing = true;/);
    assert.match(cefNative, /while \(!views\.empty\(\) && GetTickCount64\(\) - drain_started < 5000\)[\s\S]*?if \(!views\.empty\(\)\) \{[\s\S]*?std::quick_exit\(27\);[\s\S]*?CefShutdown\(\);/);
    assert.match(cefView, /VeilCefLiveViewCount\(\)/);
});

const cefSmoke = await readFile('apps/cef-smoke/wpf/WpfSmoke.cs', 'utf8');
test('WPF fixture retains the original closing identity and waits for the vault task', () => {
    assert.match(cefSmoke, /window\.Closing \+= \(_, e\) =>\s*\{\s*if \(!closing\)\s*\{\s*closing = true;\s*closingHandle = browser\.NativeHandle;/);
    assert.match(cefSmoke, /CefNative\.VeilCefCancelOwnedAttachment\(closingHandle\);\s*vaultStream\?\.Complete\(false\);/);
    assert.match(cefSmoke, /if \(windowClosed && CefNative\.VeilCefClosed\(closingHandle\) != 0 &&\s*CefNative\.VeilCefLiveViewCount\(\) == 0 && \(vaultStream is null \|\| vaultStream\.Finished\.IsCompleted\) &&\s*\(parallelKeep is null \|\| parallelKeep\.Finished\.IsCompleted\) &&\s*\(parallelCancel is null \|\| parallelCancel\.Finished\.IsCompleted\)\)[\s\S]*?app\.Shutdown\(\);/);
});


test('CEF permits two views only in the synthetic fixture and proves independent close', () => {
    assert.match(cefNative, /constexpr unsigned kFixtureViewLimit = 2;/);
    assert.match(cefNative, /unsigned ViewLimit\(\) \{ return \(fixture_enabled \|\| tabbed_development_enabled\) \? kFixtureViewLimit : kDevelopmentViewLimit; \}/);
    assert.match(cefNative, /if \(views\.size\(\) >= ViewLimit\(\)/);
    assert.match(cefView, /privateProfileName is not null \|\| views\.Count >= CefNative\.VeilCefViewLimit\(\)/);
    assert.match(cefSmoke, /var second = \(CefDevelopmentView\)engine\.CreateView\(\);/);
    assert.match(cefSmoke, /secondaryHandle == browser\.NativeHandle \|\|[\s\S]*?VeilCefLiveViewCount\(\) != 2/);
    assert.match(cefSmoke, /secondaryWindowClosed && CefNative\.VeilCefClosed\(secondaryHandle\) != 0/);
    assert.match(cefSmoke, /VeilCefSetMuted\(secondaryHandle, 1\);[\s\S]*?VeilCefLiveViewCount\(\) != 1/);
});


test('CEF managed view reservations are reclaimed only after disposal and native closure', () => {
    assert.match(cefView, /views\.RemoveAll\(static view => view\.IsSlotReleased\);[\s\S]*?public IBrowserEngineView CreateView[\s\S]*?ReapReleasedViews\(\);[\s\S]*?views\.Add\(view\);/);
    assert.match(cefView, /IsSlotReleased => disposed && NativeHandle == 0 &&\s*\(retiredHandle == 0 \|\| CefNative\.VeilCefClosed\(retiredHandle\) != 0\)/);
    assert.match(cefView, /if \(NativeHandle != 0\) retiredHandle = NativeHandle;\s*CefNative\.VeilCefDetachCallbacks/);
    assert.match(cefView, /protected override void Dispose\(bool disposing\)\s*\{\s*if \(disposing\)\s*\{\s*Dispatcher.VerifyAccess\(\);\s*disposed = true;\s*InvalidateFixtureLoginContext\(\);\s*\}\s*base.Dispose\(disposing\);/);
    assert.match(cefView, /if \(disposed \|\| NativeHandle != 0 \|\| \(retiredHandle != 0 && CefNative\.VeilCefClosed\(retiredHandle\) == 0\)\)/);
    assert.match(cefSmoke, /var reservation = engine\.CreateView\(\);\s*bool reservedLimit = Rejects\(\(\) => engine\.CreateView\(\)\);[\s\S]*?bool unattachedRefused = RejectsInactiveCommands\(reservation\);\s*reservation\.Dispose\(\);\s*bool disposedRefused = RejectsInactiveCommands\(reservation\);/);
    assert.match(cefSmoke, /firstSecondaryHandle = secondaryHandle;[\s\S]*?OpenSecondary\("\/wpf-isolation-reopened"\)/);
    assert.match(cefSmoke, /secondaryHandle <= firstSecondaryHandle \|\| CefNative\.VeilCefClosed\(firstSecondaryHandle\) == 0/);
});


test('CEF parallel fixture cancels only its own stream and waits for both vault workers', () => {
    assert.match(cefNative, /const bool parallel = path == "\/wpf-owned-parallel-keep" \|\| path == "\/wpf-owned-parallel-cancel";/);
    assert.match(cefNative, /if \(!frame \|\| !CefParseURL\(frame->GetURL\(\), source\) \|\|\s*CefString\(&source\.origin\) != CefString\(&parts\.origin\)\) return 0;\s*if \(parallel\) \{\s*const CefString source_path\(&source\.path\);\s*if \(\(path == "\/wpf-owned-parallel-keep" && source_path != "\/wpf-first"\) \|\|\s*\(path == "\/wpf-owned-parallel-cancel" && source_path != "\/wpf-isolation-reopened"\)\) return 0;/);
    assert.match(cefSmoke, /VeilCefStartOwnedAttachment\(browser\.NativeHandle, keepUrl, keep\.ChunkCallback\)[\s\S]*?VeilCefStartOwnedAttachment\(secondaryHandle, cancelUrl, cancel\.ChunkCallback\)/);
    assert.match(cefSmoke, /parallelKeep!\.ReceivedBytes > 0 && parallelCancel!\.ReceivedBytes > 0/);
    assert.match(cefSmoke, /canceledByteCount = parallelCancel\.ReceivedBytes;\s*CefNative\.VeilCefCancelOwnedAttachment\(secondaryHandle\);\s*parallelCancel\.Complete\(false\);/);
    assert.match(cefSmoke, /parallelKeep!\.Complete\(true\);/);
    assert.match(cefSmoke, /kept\.ReceivedBytes != FixtureVault\.BodySize \|\| canceled\.ReceivedBytes != canceledByteCount/);
});


const cefTabbed = await readFile('apps/cef-smoke/wpf/TabbedDevelopmentHost.cs', 'utf8');
test('CEF opt-in tab shell keeps native views parented and routes commands to the selected view', () => {
    assert.match(cefSmoke, /GetEnvironmentVariable\("VEIL_CEF_WPF_TABS"\) == "1"/);
    assert.match(cefNative, /tabbed_development_enabled =\s*GetEnvironmentVariableW\(L"VEIL_CEF_WPF_TABS", tabs_mode, 2\) == 1 && tabs_mode\[0\] == L'1';/);
    assert.match(cefTabbed, /pages\.Children\.Add\(view\.Element\);\s*Select\(tab\);/);
    assert.match(cefTabbed, /ReferenceEquals\(item, active\) && item.InternalPage is null \? Visibility\.Visible : Visibility\.Hidden/);
    assert.match(cefTabbed, /private void NavigateAddress\(\)[\s\S]*?requested.StartsWith\("veil:", StringComparison.OrdinalIgnoreCase\)[\s\S]*?TryShowInternalPage\(tab, requested\)[\s\S]*?return; \/\/ Never pass an internal address to CEF./);
    assert.match(cefTabbed, /tab\.Closing && CefNative\.VeilCefReadyToClose\(tab\.ClosingId\) != 0[\s\S]*?tab\.View\.Dispose\(\);[\s\S]*?pages\.Children\.Remove/);
    assert.match(cefNative, /bool DoClose\(CefRefPtr<CefBrowser>\) override \{\s*if \(!tabbed_development_enabled\) return false;[\s\S]*?state_->tab_close_ready = true;\s*return true;/);
    assert.match(cefNative, /int VeilCefReadyToClose\(uint64_t id\) \{[\s\S]*?return !state \|\| state->tab_close_ready \|\|/);
    assert.match(cefTabbed, /shuttingDown && tabs\.Count == 0 && retired\.Count == 0/);
    assert.match(cefTabbed, /if \(hosts\.Count != 0 \|\| CefNative\.VeilCefLiveViewCount\(\) != 0\) return;[\s\S]*?app\.Shutdown\(\);/);
});


test('page fullscreen exit is a narrow adapter operation and window shutdown disposes pending views', () => {
    assert.match(engineContract, /Task<bool> TryExitPageFullScreenAsync\(\);/);
    assert.match(webView2, /public async Task<bool> TryExitPageFullScreenAsync\(\)[\s\S]*?if \(IsPageFullScreen != true\) return false;\s*await Core\.ExecuteScriptAsync\("document\.fullscreenElement && document\.exitFullscreen\(\)"\);/);
    assert.match(cefView, /public async Task<bool> TryExitPageFullScreenAsync\(\)/);
    assert.doesNotMatch(tabs, /CoreWebView2|ExecuteScriptAsync/);
    assert.match(tabs, /bool Current\(\) => AcceptTabEvents\(tab\) && Active == tab && tab\.NavigationEpoch == epoch;[\s\S]*?await tab\.EngineView\.TryExitPageFullScreenAsync\(\) && Current\(\)/);
    assert.match(browser, /initializingViews\.Add\(engineView\);\s*try\s*\{\s*Pages\.Children\.Add\(element\);\s*await engineView\.InitializeAsync\(\);/);
    assert.match(browser, /finally \{ initializingViews\.Remove\(engineView\); \}/);
    assert.match(browser, /if \(session\.IsPrivate\) DeletePrivateProfile\(\);[\s\S]*?foreach \(var view in ownedTabs\.Select\(tab => tab\.EngineView\)\.Concat\(initializingViews\)\.Distinct\(\)\.ToArray\(\)\)\s*view\.Dispose\(\);/);
});


test('site data inspection exposes only narrow read-only capability and refuses private profiles', () => {
    assert.match(engineContract, /internal interface IEngineSiteDataReader\s*\{\s*Task<IReadOnlyList<string>> GetCookieDomainsAsync\(\);[\s\S]*?Task<double\?> GetOriginStorageUsageAsync\(string origin\);/);
    assert.match(webView2, /: IBrowserEngineView, IEngineSiteDataReader/);
    assert.match(webView2, /RequireStandardSiteDataCore\(\)\s*\{\s*var core = Core;\s*if \(core\.Profile\.IsInPrivateModeEnabled\)\s*throw new InvalidOperationException/);
    assert.match(webView2, /var cookies = await core\.CookieManager\.GetCookiesAsync\(""\);\s*if \(!ReferenceEquals\(core, RequireStandardSiteDataCore\(\)\)\)[\s\S]*?return cookies\.Select\(cookie => cookie\.Domain\)\.Where\(SiteDataPolicy\.ValidDomain\)\.ToArray\(\);/);
    assert.match(webView2, /if \(SiteDataPolicy\.Origin\(origin\) != origin\)[\s\S]*?CallDevToolsProtocolMethodAsync\("Storage\.getUsageAndQuota",[\s\S]*?if \(!ReferenceEquals\(core, RequireStandardSiteDataCore\(\)\)\)/);
    assert.match(webView2, /usage\.ValueKind == System\.Text\.Json\.JsonValueKind\.Number &&\s*usage\.TryGetDouble\(out double bytes\) && double\.IsFinite\(bytes\) && bytes >= 0\s*\? bytes : null;/);
    assert.match(cefView, /: HwndHost, IBrowserEngineView, IEngineSiteDataReader/);
    assert.match(siteData, /source\.EngineView is not IEngineSiteDataReader reader \|\|\s*source\.EngineView is not IEngineSiteDataWriter writer \|\|\s*source\.View\.CoreWebView2 is not \{ \} web \|\| web\.Profile\.IsInPrivateModeEnabled/);
    assert.match(siteData, /await reader\.GetOriginStorageUsageAsync\(origin\);\s*if \(!SourceStillValid\(\) \|\| permissionSelectionEpoch != confirmedSelectionEpoch \|\|\s*capability\.SiteDataSupport != support\) return;/);
    assert.doesNotMatch(siteData, /Storage\.getUsageAndQuota|cookie\.Value/);
    assert.doesNotMatch(siteData, /CookieManager|CallDevToolsProtocolMethodAsync|ClearBrowsingDataAsync/);
});


test('site data mutations are exact-scope capabilities with authorization rechecked before native operations', () => {
    assert.match(engineContract, /internal interface IEngineSiteDataWriter[\s\S]*?Task<int\?> DeleteCookieDomainAsync\(string domain, Func<bool> stillAuthorized\);[\s\S]*?Task<bool> ClearOriginStorageAsync\(string origin, Func<bool> stillAuthorized\);[\s\S]*?Task<bool> ClearProfileDataAsync\(EngineProfileDataKinds kinds, Func<bool> stillAuthorized\);/);
    assert.match(cefView, /: HwndHost, IBrowserEngineView, IEngineSiteDataReader, IEngineSiteDataWriter/);
    assert.match(webView2, /if \(!SiteDataPolicy\.ValidDomain\(domain\)\)[\s\S]*?var fresh = await core\.CookieManager\.GetCookiesAsync\(""\);\s*if \(!stillAuthorized\(\)\) return null;\s*if \(!ReferenceEquals\(core, RequireStandardSiteDataCore\(\)\)\)/);
    assert.match(webView2, /SiteDataPolicy\.SameCookieDomain\(cookie\.Domain, domain\)\) continue;\s*core\.CookieManager\.DeleteCookie\(cookie\);/);
    assert.match(webView2, /if \(string\.IsNullOrEmpty\(origin\) \|\| SiteDataPolicy\.Origin\(origin\) != origin\)[\s\S]*?if \(!stillAuthorized\(\)\) return false;\s*var core = RequireStandardSiteDataCore\(\);\s*await core\.CallDevToolsProtocolMethodAsync\("Storage\.clearDataForOrigin",\s*System\.Text\.Json\.JsonSerializer\.Serialize\(new \{ origin, storageTypes = SiteDataPolicy\.OriginStorageTypes \}\)\)/);
    assert.match(webView2, /if \(kinds == EngineProfileDataKinds\.None \|\| \(kinds & ~allowed\) != 0\)[\s\S]*?if \(!stillAuthorized\(\)\) return false;\s*var core = RequireStandardSiteDataCore\(\);/);
    assert.match(webView2, /nativeKinds \|= CoreWebView2BrowsingDataKinds\.Cookies;/);
    assert.match(webView2, /nativeKinds \|= CoreWebView2BrowsingDataKinds\.AllDomStorage;/);
    assert.match(webView2, /nativeKinds \|= CoreWebView2BrowsingDataKinds\.DiskCache;/);
    assert.doesNotMatch(webView2, /CoreWebView2BrowsingDataKinds\.(AllProfile|Settings)/);
    assert.match(siteData, /if \(!await writer\.ClearOriginStorageAsync\(origin, StillAuthorized\)\) return;/);
    assert.match(siteData, /if \(!await writer\.ClearProfileDataAsync\(kinds, StillAuthorized\)\) return;/);
    assert.match(siteData, /if \(!StillAuthorized\(\)\) return;\s*remaining = \(await reader\.GetCookieDomainsAsync\(\)\)\.Count/);
});


test('CEF cookie domain enumeration is a bounded read-only fixture operation tied to view lifetime', () => {
    assert.match(cefNative, /class CookieDomainVisitor final : public CefCookieVisitor[\s\S]*?~CookieDomainVisitor\(\) override \{ scan_->done\.store\(true, std::memory_order_release\); \}/);
    assert.match(cefNative, /delete_cookie = false;\s*const auto domain = CefString\(&cookie\.domain\)\.ToWString\(\);/);
    assert.match(cefNative, /if \(!fixture_enabled \|\| !state \|\| !browser \|\| state->closing \|\| state->cookie_scan\) return 0;/);
    assert.match(cefNative, /browser->GetHost\(\)->GetRequestContext\(\);[\s\S]*?context->GetCookieManager\(nullptr\)[\s\S]*?VisitAllCookies\(new CookieDomainVisitor\(scan\)\)/);
    assert.match(cefNative, /if \(!scan->done\.load\(std::memory_order_acquire\)\) return 0;/);
    assert.match(cefView, /ulong id = NativeHandle;[\s\S]*?VeilCefStartCookieDomainScan\(id\)[\s\S]*?if \(NativeHandle != id\) throw new InvalidOperationException/);
    assert.match(cefView, /finally \{ CefNative\.VeilCefEndCookieDomainScan\(id\); \}/);
    assert.match(cefView, /GetOriginStorageUsageAsync\(string origin\)[\s\S]*?finally \{ CefNative\.VeilCefEndStorageUsage\(id\); \}/);
    assert.match(cefTabbed, /emptyDomains\.Result\.Count != 0/);
    assert.match(cefTabbed, /firstDomains\.Result\.Count != 2 \|\| secondDomains\.Result\.Count != 2/);
    assert.match(cefTabbed, /VeilCefCookieDomainScanStatus\(secondId\) != -1/);
});


test('CEF exact synthetic cookie deletion rechecks per-cookie authorization and rejects stale scans', () => {
    assert.match(cefNative, /class ExactCookieDeleteVisitor final : public CefCookieVisitor[\s\S]*?delete_cookie = false;\s*if \(!CefCurrentlyOn\(TID_UI\) \|\| total > 4096\)/);
    assert.match(cefNative, /if \(scan_->scope == CookieDeleteScope::ExactDomain &&\s*CefString\(&cookie\.domain\)\.ToWString\(\) != scan_->domain\) return true;[\s\S]*?if \(!scan_->authorize\(id_\) \|\| state->closing \|\| LookupView\(id_\) != state \|\|\s*state->cookie_delete != scan_\)[\s\S]*?delete_cookie = true;/);
    assert.match(cefNative, /if \(exact != L"127\.0\.0\.1" && exact != L"localhost"\) return 0;/);
    assert.match(cefNative, /if \(scan->denied\) return scan->requested == 0 \? -2 : -1;/);
    assert.match(cefView, /private static readonly CefNative\.CookieDeleteAuthorization cookieDeleteAuthorization = AuthorizeCookieDelete;/);
    assert.match(cefView, /cookieDeleteAuthorizations\.TryAdd\(id,[\s\S]*?NativeHandle == id &&[\s\S]*?stillAuthorized\(\)/);
    assert.match(cefView, /if \(started\) CefNative\.VeilCefEndCookieDelete\(id\);\s*cookieDeleteAuthorizations\.Remove\(id\);/);
    assert.match(cefView, /ClearProfileDataAsync[\s\S]*?if \(kinds == EngineProfileDataKinds\.Cookies\)[\s\S]*?if \(kinds == EngineProfileDataKinds\.DiskCache\)[\s\S]*?throw new NotSupportedException/);
    assert.match(cefTabbed, /cookieDeletion\.Result is not null \|\|\s*deletionAuthorizationChecks < 2/);
    assert.match(cefTabbed, /firstDomains\.Result\.Count != 1 \|\| firstDomains\.Result\[0\] != "localhost"/);
});


test('CEF fixture profile cookie clear requires explicit cookie-only scope and preserves storage', () => {
    assert.match(cefNative, /enum class CookieDeleteScope \{ ExactDomain, FixtureProfile \};/);
    assert.match(cefNative, /else if \(scope != CookieDeleteScope::FixtureProfile \|\| !tabbed_development_enabled \|\| !exact\.empty\(\)\)/);
    assert.match(cefNative, /VeilCefStartCookieDelete\([\s\S]*?if \(!domain\) return 0;\s*return StartCookieDelete\(id, CookieDeleteScope::ExactDomain, domain, authorize\);/);
    assert.match(cefNative, /VeilCefStartProfileCookieDelete\([\s\S]*?return StartCookieDelete\(id, CookieDeleteScope::FixtureProfile, L"", authorize\);/);
    assert.match(cefView, /if \(kinds == EngineProfileDataKinds\.Cookies\)\s*return await DeleteCookiesAsync\(null, stillAuthorized\) is not null;/);
    assert.match(cefTabbed, /EngineProfileDataKinds\.Cookies \| EngineProfileDataKinds\.DomStorage, \(\) => true/);
    assert.match(cefTabbed, /EngineProfileDataKinds\.Cookies, \(\) => false/);
    assert.match(cefTabbed, /Explicit profile cookie clear returned an empty cookie scan/);
    assert.match(cefTabbed, /Profile cookie clear preserved both origin localStorage markers/);
});


test('CEF storage usage exposes only a fixed numeric observation for fixture origins', () => {
    assert.match(cefNative, /if \(!fixture_enabled \|\| !tabbed_development_enabled\) return false;/);
    assert.match(cefNative, /return origin == L"http:\/\/127\.0\.0\.1:" \+ port \|\| origin == L"http:\/\/localhost:" \+ port;/);
    assert.match(cefNative, /if \(!CefCurrentlyOn\(TID_UI\) \|\| !origin \|\| !IsFixtureStorageOrigin\(origin\)\) return 0;/);
    assert.match(cefNative, /message_id != scan_->message_id\) return;/);
    assert.match(cefNative, /result_size > 65536\) return;/);
    assert.match(cefNative, /if \(type != VTYPE_INT && type != VTYPE_DOUBLE\) return;/);
    assert.match(cefNative, /if \(!std::isfinite\(bytes\) \|\| bytes < 0\) return;/);
    assert.match(cefNative, /ExecuteDevToolsMethod\(0, "Storage\.getUsageAndQuota", parameters\)/);
    assert.match(cefNative, /storage_usage_registration = nullptr;\s*storage_usage\.reset\(\);/);
    assert.match(cefView, /SiteDataPolicy\.Origin\(origin\) != origin[\s\S]*?VeilCefStartStorageUsage\(id, origin\)/);
    assert.match(cefView, /return double\.IsFinite\(bytes\) && bytes >= 0 \? bytes : null;/);
    assert.match(cefTabbed, /rejectedUsage\.Exception\?\.GetBaseException\(\) is not InvalidOperationException/);
    assert.match(cefTabbed, /Distinct fixture origins returned distinct finite storage usage/);
});


test('CEF origin storage clear has a fixed allowlist and authorization before dispatch', () => {
    assert.match(cefNative, /if \(!CefCurrentlyOn\(TID_UI\) \|\| !origin \|\| !IsFixtureStorageOrigin\(origin\) \|\| !authorize\) return 0;/);
    assert.match(cefNative, /parameters->SetString\("storageTypes", "local_storage,indexeddb,cache_storage,service_workers,websql,file_systems"\);/);
    assert.match(cefNative, /const bool allowed = authorize\(id\) != 0;\s*if \(allowed && LookupView\(id\) == state && !state->closing && state->storage_clear == request\)\s*\{\s*request->message_id = host->ExecuteDevToolsMethod\(0, "Storage\.clearDataForOrigin", parameters\);/);
    assert.match(cefNative, /message_id != request_->message_id\) return;/);
    assert.match(cefNative, /storage_clear_registration = nullptr;\s*storage_clear\.reset\(\);/);
    assert.match(cefView, /int start = CefNative\.VeilCefStartStorageClear\(id, origin, cookieDeleteAuthorization\);\s*if \(start == -2\) return false;/);
    assert.match(cefView, /if \(started\) CefNative\.VeilCefEndStorageClear\(id\);\s*cookieDeleteAuthorizations\.Remove\(id\);/);
    assert.match(cefTabbed, /storageClear\.Result \|\|\s*deletionAuthorizationChecks < 2/);
    assert.match(cefTabbed, /Exact origin storage clear preserved the other origin and cookie scope/);
});


test('CEF HTTP cache clear is confined to the explicit disk-backed synthetic fixture and fixed command', () => {
    assert.match(cefNative, /if \(fixture_enabled && tabbed_development_enabled\)\s*CefString\(&settings\.cache_path\) = profile\.wstring\(\);/);
    assert.match(cefNative, /VeilCefStartHttpCacheClear\([\s\S]*?if \(!CefCurrentlyOn\(TID_UI\) \|\| !fixture_enabled \|\| !tabbed_development_enabled \|\| !authorize\) return 0;/);
    assert.match(cefNative, /context->GetCachePath\(\)\.ToWString\(\) != \(std::filesystem::path\(profile_root\) \/ L"Default"\)\.wstring\(\)/);
    assert.match(cefNative, /const bool allowed = authorize\(id\) != 0;\s*if \(allowed && LookupView\(id\) == state && !state->closing && state->storage_clear == request\)\s*\{\s*request->message_id = host->ExecuteDevToolsMethod\(0, "Network\.clearBrowserCache", nullptr\);/);
    assert.match(cefView, /if \(kinds == EngineProfileDataKinds\.DiskCache\)\s*return await ClearHttpCacheAsync\(stillAuthorized\);\s*throw new NotSupportedException/);
    assert.match(cefView, /int start = CefNative\.VeilCefStartHttpCacheClear\(id, cookieDeleteAuthorization\);\s*if \(start == -2\) return false;/);
    assert.match(cefTabbed, /EngineProfileDataKinds\.Cookies \| EngineProfileDataKinds\.DiskCache, \(\) => true/);
    assert.match(cefTabbed, /HTTP cache clear refetched resource and preserved origin storage/);
});


test('CEF known-origin batch never claims profile-wide DOM storage coverage and reports partial authorization', () => {
    assert.match(cefView, /internal async Task<int> ClearKnownFixtureOriginsAsync\(Func<bool> stillAuthorized\)/);
    assert.match(cefView, /Environment\.GetEnvironmentVariable\("VEIL_CEF_WPF_TABS"\) != "1"[\s\S]*?fixture\.Host != "127\.0\.0\.1"/);
    assert.match(cefView, /string\[\] origins = \[\s*fixture\.GetLeftPart\(UriPartial\.Authority\),\s*new UriBuilder\(fixture\) \{ Host = "localhost" \}\.Uri\.GetLeftPart\(UriPartial\.Authority\)\s*\];/);
    assert.match(cefView, /foreach \(string origin in origins\)[\s\S]*?if \(NativeHandle != id\) throw new InvalidOperationException[\s\S]*?if \(!await ClearOriginStorageAsync\(origin, stillAuthorized\)\) return completed;\s*completed\+\+;/);
    assert.match(cefView, /Known-origin clear acknowledged \{completed\} of \{origins\.Length\} requests; other changes may have been applied/);
    assert.match(cefTabbed, /EngineProfileDataKinds\.DomStorage, \(\) => true[\s\S]*?storageClear\.Exception\?\.GetBaseException\(\) is not NotSupportedException/);
    assert.match(cefTabbed, /knownOriginClear\.Result != 0/);
    assert.match(cefTabbed, /knownOriginClear\.Result != 1/);
    assert.match(cefTabbed, /knownOriginClear\.Result != 2/);
    assert.match(cefTabbed, /Known-origin batch cleared both fixture origins without claiming full profile clear/);
});


test('site-data capability metadata gates UI and does not promote CEF fixture to product', async () => {
    const dialog = await readFile('apps/desktop/SiteDataDialog.cs', 'utf8');
    const policy = await readFile('apps/desktop/SiteDataPolicy.cs', 'utf8');
    assert.match(engineContract, /internal interface IEngineSiteDataCapabilities\s*\{\s*SiteDataCapabilities SiteDataSupport \{ get; \}/);
    assert.match(webView2, /!disposed && NativeView\.CoreWebView2 is \{ \} core && !core\.Profile\.IsInPrivateModeEnabled\s*\? SiteDataCapabilities\.StandardWebView2 : SiteDataCapabilities\.Unavailable/);
    assert.match(cefView, /SiteDataCapabilities\.CefTabFixture : SiteDataCapabilities\.Unavailable/);
    assert.match(policy, /CefTabFixture = new\(SiteDataScope\.SyntheticFixture,\s*true, true, true, true, EngineProfileDataKinds\.Cookies \| EngineProfileDataKinds\.DiskCache, false\)/);
    assert.match(siteData, /support\.Scope != SiteDataScope\.Product \|\| !support\.ReadCookieDomains/);
    assert.match(siteData, /if \(capability\.SiteDataSupport != support \|\| !support\.Supports\(selection\)\) return;/);
    assert.match(siteData, /if \(!support\.SupportsProfile\(kinds\)\) return;/);
    assert.match(dialog, /if \(!support\.Supports\(value\)\) return;/);
    assert.match(dialog, /allStorage\.IsEnabled = support\.SupportsProfile\(EngineProfileDataKinds\.DomStorage\)/);
    assert.match(dialog, /void Sync\(\) => clearAll\.IsEnabled = support\.Supports\(new SiteDataSelection/);
});


test('CEF tab fixture checks fresh-process isolation before removing only its owned temporary root', async () => {
    const runner = await readFile('tests/cef/tabs-smoke.mjs', 'utf8');
    const singleRunner = await readFile('tests/cef/wpf-smoke.mjs', 'utf8');
    assert.match(cefTabbed, /freshProfileProbe = fixture is not null && Environment\.GetEnvironmentVariable\("VEIL_CEF_WPF_TABS_FRESH_PROBE"\) == "1";/);
    assert.match(cefTabbed, /Persistent synthetic cookie present before shutdown/);
    assert.match(cefTabbed, /Fresh process saw no earlier LocalStorage or CacheStorage/);
    assert.match(runner, /mkdtemp\(join\(fixtureTemp, fresh \? 'fresh-' : 'seed-'\)\)/);
    assert.match(runner, /VEIL_CEF_WPF_TABS_FRESH_PROBE: fresh \? '1' : '0'/);
    assert.match(runner, /const fresh = await runFixture\(true\);[\s\S]*?assert\.notEqual\(fresh\.profile, profile\);[\s\S]*?cookieChecks\.get\('\/tabs-fresh-probe'\), ''/);
    assert.match(runner, /assertNoFixtureProcesses\(\);[\s\S]*?lstat\(fixtureTemp\)[\s\S]*?await rm\(fixtureTemp, \{ recursive: true, force: false, maxRetries: 5, retryDelay: 200 \}\)/);
    assert.match(runner, /if \(!passed\) console\.error\('Fixture evidence directory/);
    assert.match(singleRunner, /env: \{ \.\.\.Object\.fromEntries\([\s\S]*?TEMP: fixtureTemp, TMP: fixtureTemp, VEIL_CEF_WPF_TABS: '0', VEIL_CEF_WPF_TABS_FRESH_PROBE: '0',\s*VEIL_CEF_WPF_TEST_URL: url, VEIL_CEF_WPF_VAULT_EXE: vault \}/);
    assert.doesNotMatch(singleRunner, /cwd: dirname\(executable\),\s*VEIL_CEF_WPF_TABS:/);
    for (const source of [runner, singleRunner])
        assert.match(source, /Object\.entries\(process\.env\)\.filter\(\(\[key\]\) =>\s*!\[[^\]]*'VEIL_CEF_WPF_TABS_FRESH_PROBE'[^\]]*\]\.includes\(key\.toUpperCase\(\)\)/);
    assert.match(runner, /-not \$p\.ExecutablePath -and \$p\.Name -eq \[IO\.Path\]::GetFileName/);
});


test('login form capability permits only fixed host operations on the exact live standard HTTPS page', async () => {
    const contract = await readFile('apps/desktop/Engine/IEngineLoginForms.cs', 'utf8');
    assert.match(contract, /Task<bool> ProbeLoginFormAsync\(string origin, string page, Func<bool> stillAuthorized\);/);
    assert.match(contract, /Task<SavedLogin\?> ReadLoginFormAsync\(string origin, string page, Func<bool> stillAuthorized\);/);
    assert.match(contract, /Task<bool> FillLoginFormAsync\(SavedLogin login, string page, Func<bool> stillAuthorized\);/);
    assert.match(contract, /ToString\(\) => "\[SavedLogin redacted\]"/);
    assert.doesNotMatch(contract, /ExecuteScriptAsync|PostWebMessage|SubmitForm/);
    assert.match(webView2, /NativeView\.Dispatcher\.VerifyAccess\(\);\s*if \(disposed \|\| SitePermissionPolicy\.Origin\(origin\) != origin \|\|\s*SitePermissionPolicy\.Origin\(page\) != origin \|\| !stillAuthorized\(\)\) return null;/);
    assert.match(webView2, /!core\.Profile\.IsInPrivateModeEnabled &&\s*string\.Equals\(core\.Source, page, StringComparison\.Ordinal\)/);
    assert.match(webView2, /core\.ExecuteScriptAsync\(LoginFormPolicy\.Probe\(origin, page\)\);\s*return ReferenceEquals\(core, LoginCore\(origin, page, stillAuthorized\)\) && result == "true";/);
    assert.match(webView2, /core\.ExecuteScriptAsync\(LoginFormPolicy\.Read\(origin, page\)\);\s*if \(!ReferenceEquals\(core, LoginCore\(origin, page, stillAuthorized\)\)\) return null;\s*return LoginFormPolicy\.Decode\(origin, json\);/);
    assert.match(webView2, /core\.ExecuteScriptAsync\(LoginFormPolicy\.Fill\(login, page\)\);\s*return ReferenceEquals\(core, LoginCore\(login\.Origin, page, stillAuthorized\)\) && result == "true";/);
    assert.doesNotMatch(cefView, /:\s*HwndHost[^\n]*IEngineLoginForms|ReadLoginFormAsync|FillLoginFormAsync/);
});


test('CEF login fixture exposes only a bounded boolean observation', async () => {
    const runner = await readFile('tests/cef/tabs-smoke.mjs', 'utf8');
    assert.match(cefNative, /!IsFixtureStorageOrigin\(origin\) \|\| origin\.rfind\(L"http:\/\/127\.0\.0\.1:", 0\) != 0/);
    assert.match(cefNative, /if \(page == origin \+ path\) return true;/);
    assert.match(cefNative, /state->page_source != page \|\| browser->GetMainFrame\(\)->GetURL\(\)\.ToWString\(\) != page/);
    assert.match(cefNative, /remote->GetString\("type"\) != "boolean" \|\| remote->GetType\("value"\) != VTYPE_BOOL/);
    assert.match(cefNative, /probe_->status = remote->GetBool\("value"\) \? 1 : 2;/);
    assert.match(cefNative, /if \(frame->IsMain\(\)\) state_->InvalidateLoginProbe\(\);/);
    const probe = cefNative.slice(cefNative.indexOf('static int StartFixtureLoginObservation('), cefNative.indexOf('int VeilCefFixtureLoading('));
    assert.doesNotMatch(probe, /\.submit\(|\.requestSubmit\(/);
    assert.match(probe, /case FixtureLoginOperation::Probe:\s*expression \+= "return true;";\s*break;\s*case FixtureLoginOperation::CheckValues:\s*expression \+= "return user\.value==='veil-synthetic-user'&&pass\.value==='veil-synthetic-marker';";/);
    assert.match(probe, /return StartFixtureLoginObservation\(id, origin, page, FixtureLoginOperation::Probe, nullptr\);/);
    assert.match(probe, /ExecuteDevToolsMethod\(0, "Runtime\.evaluate", parameters\)/);
    assert.match(cefView, /if \(!Current\(\)\) return null;\s*return status switch \{ 1 => true, 2 => false, _ => null \};\s*\}\s*finally\s*\{[\s\S]*?if \(started\) CefNative\.VeilCefEndLoginProbe\(id\);\s*loginOperationActive = false;/);
    assert.match(probe, /expected_list->SetString\(0, CefString\(page\)\);\s*expected->SetList\(expected_list\);\s*const auto quoted_page = CefWriteJSON\(expected, JSON_WRITER_DEFAULT\)/);
    assert.match(probe, /\}catch\{return null;\}/);
    assert.match(cefTabbed, /loginProbe\.Result is null \|\|\s*loginProbe\.Result\.Value != \(loginProbeIndex == 0\)/);
    assert.match(cefTabbed, /loginProbe\.Result is not null \|\| deletionAuthorizationChecks < 2/);
    assert.match(runner, /f\.contentDocument\.querySelector/);
    assert.match(runner, /requests\.filter\(x => x === '\/tabs-login-frame-child'\)\.length, 1/);
    assert.match(cefTabbed, /Login probe discarded result after authorization expired/);
    assert.match(runner, /assert\.ok\(!requests\.includes\('\/unused-login'\)/);
});


test('CEF synthetic login values test returns equality only and authorizes native dispatch', async () => {
    const runner = await readFile('tests/cef/tabs-smoke.mjs', 'utf8');
    assert.match(cefNative, /static bool IsFixtureLoginValuesPage[\s\S]*?page == origin \+ L"\/tabs-login-read" \|\|[\s\S]*?page == origin \+ L"\/tabs-login-read-empty" \|\|[\s\S]*?page == origin \+ L"\/tabs-login-read-mismatch";/);
    assert.match(cefNative, /case FixtureLoginOperation::CheckValues:\s*if \(!authorize \|\| !IsFixtureLoginValuesPage\(origin, page\)\) return 0;/);
    assert.match(cefNative, /const bool allowed = operation == FixtureLoginOperation::Probe \|\| authorize\(id\) != 0;[\s\S]*?state->login_probe == probe && probe->status == 0 && current == browser[\s\S]*?ExecuteDevToolsMethod\(0, "Runtime\.evaluate", parameters\)/);
    assert.match(cefView, /internal Task<bool\?> CheckFixtureLoginValuesAsync[\s\S]*?FixtureLoginOperation\.CheckValues\);/);
    assert.match(cefView, /CefNative\.VeilCefStartLoginValuesCheck\(id, origin, page, authorize\)[\s\S]*?GC\.KeepAlive\(authorize\);/);
    assert.match(cefTabbed, /deletionAuthorizationChecks != 2/);
    assert.match(cefTabbed, /loginProbe\.Result\.Value != \(loginValuesIndex == 0\)/);
    assert.match(runner, /!fresh\.evidence\.includes\('veil-synthetic-user'\) && !fresh\.evidence\.includes\('veil-synthetic-marker'\)/);
    assert.doesNotMatch(cefView, /:\s*HwndHost[^\n]*IEngineLoginForms|Task<SavedLogin\?>/);
});


test('CEF synthetic login fill is a fixed fixture operation with independent state verification', async () => {
    const runner = await readFile('tests/cef/tabs-smoke.mjs', 'utf8');
    assert.match(cefNative, /case FixtureLoginOperation::Fill:\s*case FixtureLoginOperation::CheckFillState:\s*if \(!authorize \|\| !IsFixtureLoginFillPage\(origin, page\)\) return 0;/);
    assert.match(cefNative, /if\(pass\.value\|\|\(user\.value&&user\.value!=='veil-synthetic-user'\)\)return false;\s*const set=/);
    assert.match(cefNative, /set\.call\(user,'veil-synthetic-user'\);\s*set\.call\(pass,'veil-synthetic-marker'\);/);
    assert.match(cefNative, /form\.dataset\.inputs===events&&form\.dataset\.changes===events&&form\.dataset\.submits==='0'/);
    assert.match(cefView, /internal Task<bool\?> FillFixtureLoginAsync[\s\S]*?FixtureLoginOperation\.Fill\);/);
    assert.match(cefTabbed, /bool\? expected = loginFillIndex == 4 \? null : loginFillIndex < 2;/);
    assert.match(cefTabbed, /CheckFixtureLoginFillStateAsync[\s\S]*?loginProbe\.Result != true/);
    assert.match(runner, /loginFillFixtures\.keys\(\).*requests\.filter/);
    assert.match(runner, /f\.addEventListener\("submit"/);
    assert.doesNotMatch(cefView, /:\s*HwndHost[^\n]*IEngineLoginForms|Task<SavedLogin\?>/);
});


test('CEF login operations reject reentrant duplicate and stale navigation or selection generations', async () => {
    const runner = await readFile('tests/cef/tabs-smoke.mjs', 'utf8');
    assert.match(cefView, /if \(loginOperationActive\) return null;[\s\S]*?ulong epoch = loginContextEpoch;/);
    assert.match(cefView, /bool ContextMatches\(\) => !disposed && NativeHandle == id && loginContextEpoch == epoch/);
    assert.match(cefView, /bool Current\(\) => ContextMatches\(\) && stillAuthorized\(\) && ContextMatches\(\);[\s\S]*?loginOperationActive = true;\s*bool started = false;/);
    assert.match(cefView, /started = nativeStart == 1;\s*if \(!started\) return null;/);
    assert.match(cefTabbed, /active\?\.View\.InvalidateFixtureLoginContext\(\);\s*tab\.View\.InvalidateFixtureLoginContext\(\);/);
    for (const name of ['Navigate', 'GoBack', 'GoForward', 'Reload', 'ReloadIgnoringCache', 'Stop'])
        assert.match(cefNative, new RegExp('void VeilCef' + name + '\\([^\\n]*\\) \\{\\s*if \\(const auto state = LookupView\\(id\\)\\) state->InvalidateLoginProbe\\(\\);'));
    assert.match(cefTabbed, /duplicateLoginProbe = first\.View\.FillFixtureLoginAsync/);
    assert.match(cefTabbed, /duplicateLoginProbe is not \{ IsCompletedSuccessfully: true \} \|\| duplicateLoginProbe\.Result is not null/);
    assert.match(cefTabbed, /Select\(loginSpare!\);\s*Select\(first\);/);
    assert.match(cefTabbed, /first\.View\.Navigate\(Url\("\/tabs-login-fill-destination"\)\)/);
    assert.match(runner, /Duplicate login operation rejected without releasing original slot[\s\S]*A-B-A tab switch invalidated login authorization and preserved empty form[\s\S]*Navigation during native authorization rejected fill and preserved destination form/);
});


test('CEF login target closing revokes the old operation and identity', async () => {
    const runner = await readFile('tests/cef/tabs-smoke.mjs', 'utf8');
    assert.match(cefTabbed, /tab\.Closing = true;\s*tab\.View\.BrowserShortcutRequested = null;\s*tab\.View\.InvalidateFixtureLoginContext\(\);/);
    assert.match(cefTabbed, /if \(\+\+lifetimeAuthorizationChecks == 2\) RequestClose\(closingTarget\);[\s\S]*?return true;/);
    assert.match(cefTabbed, /CefNative\.VeilCefStartLoginFill\(closingLoginId,[\s\S]*?CefNative\.VeilCefLoginProbeStatus\(closingLoginId\) != -1/);
    assert.match(cefTabbed, /reopenedTab\.View\.NativeHandle <= closingLoginId/);
    assert.match(cefTabbed, /newTarget\.View\.CheckFixtureLoginFillStateAsync/);
    assert.match(runner, /Closing login target invalidated authorization and retired native identity[\s\S]*Reopened login view retained new identity and empty form/);
});


test('CEF login renderer fault is a single-view fixed fixture and requires explicit recovery', async () => {
    const runner = await readFile('tests/cef/tabs-smoke.mjs', 'utf8');
    assert.match(cefNative, /static bool IsFixtureLoginRendererPage[\s\S]*?IsFixtureStorageOrigin\(origin\)[\s\S]*?page == origin \+ L"\/tabs-login-renderer-failure";/);
    assert.match(cefNative, /if \(!authorize \|\| views\.size\(\) != 1 \|\| !IsFixtureLoginRendererPage\(origin, page\)\) return 0;/);
    assert.match(cefNative, /expression \+= "return new Promise\(\(\)=>\{\}\);";/);
    assert.match(cefNative, /if \(probe->renderer_wait\) parameters->SetBool\("awaitPromise", true\);/);
    const crash = cefNative.slice(cefNative.indexOf('int VeilCefCrashFixtureLoginRenderer('), cefNative.indexOf('int VeilCefFixtureLoading('));
    assert.match(crash, /views\.size\(\) != 1[\s\S]*?IsFixtureLoginRendererPage\(origin, page\)/);
    assert.match(crash, /state->login_probe->crash_requested \|\| state->login_probe->message_id <= 0 \|\|\s*state->login_probe->status != 0/);
    assert.match(crash, /ExecuteDevToolsMethod\(0, "Page\.crash", nullptr\)/);
    assert.match(cefNative, /state_->login_renderer_failed = true;\s*state_->InvalidateLoginProbe\(\);\s*Complete\(false, false, ERR_FAILED\);/);
    assert.match(cefNative, /if \(loaded\) state_->login_renderer_failed = false;/);
    assert.match(cefView, /operation == FixtureLoginOperation\.AwaitRendererFailure &&[\s\S]*?CefNative\.VeilCefCrashFixtureLoginRenderer\(id, origin, page\) != 1/);
    assert.match(cefTabbed, /freshProfileProbe && expectLoginRendererFailure && phase == 81 && tab == first/);
    assert.match(cefTabbed, /CefNative\.VeilCefStartLoginRendererWait\(firstId, origin, page, allow\) != 0/);
    assert.match(runner, /Expected renderer failure invalidated the pending login observation[\s\S]*Failed renderer refused another login observation before recovery[\s\S]*Explicit recovery navigation restored login observation on the same view with empty form/);
});


test('only explicit product login capability can reach existing encrypted credential flow', async () => {
    const contract = await readFile('apps/desktop/Engine/IEngineLoginForms.cs', 'utf8');
    const passwordUi = await readFile('apps/desktop/BrowserWindow.Passwords.cs', 'utf8');
    assert.match(contract, /enum LoginFormScope \{ Unavailable, SyntheticFixture, Product \}/);
    assert.match(contract, /!isPrivate && view is IEngineLoginForms \{ LoginScope: LoginFormScope\.Product \} forms\s*\? forms : null;/);
    assert.match(webView2, /public LoginFormScope LoginScope =>\s*!disposed && NativeView\.CoreWebView2 is \{ \} core && !core\.Profile\.IsInPrivateModeEnabled\s*\? LoginFormScope\.Product : LoginFormScope\.Unavailable;/);
    assert.match(passwordUi, /LoginFormAccess\.ProductForms\(tab\.EngineView, session\.IsPrivate\);/);
    assert.match(passwordUi, /ProductLoginForms\(tab\) is not null && SitePermissionPolicy\.Origin\(tab\.Url\) is not null/);
    assert.equal((passwordUi.match(/ProductLoginForms\(tab\) is not \{ \} forms/g) ?? []).length, 3);
    assert.equal((passwordUi.match(/ReferenceEquals\(ProductLoginForms\(tab\), forms\)/g) ?? []).length, 3);
    assert.doesNotMatch(passwordUi, /tab\.EngineView is (?:not )?IEngineLoginForms/);
    assert.doesNotMatch(cefView, /LoginFormScope\.Product|Task<SavedLogin\?>/);
});


test('CEF standard-user runtime wrapper never equates synthetic pass with product security', async () => {
    const wrapper = await readFile('scripts/test-cef-wpf.ps1', 'utf8');
    assert.match(wrapper, /\[Environment\]::UserInteractive[\s\S]*?SessionId -eq 0/);
    assert.match(wrapper, /\$principal\.IsInRole\(\[Security\.Principal\.WindowsBuiltInRole\]::Administrator\)/);
    assert.match(wrapper, /status --porcelain --untracked-files=all/);
    assert.match(wrapper, /build-cef-smoke\.ps1/);
    assert.match(wrapper, /'build', '--locked', '--release', '--bin', 'veil-vault'/);
    assert.match(wrapper, /Invoke-Stage 'win32'[\s\S]*?Invoke-Stage 'wpf'[\s\S]*?Invoke-Stage 'tabs'/);
    assert.match(wrapper, /WaitForExit\(\$Seconds \* 1000\)/);
    assert.match(wrapper, /taskkill\.exe \/PID \$child\.Id \/T \/F/);
    assert.match(wrapper, /Assert-NoTestProcesses \$executables/);
    assert.match(wrapper, /productReleaseGates = 'NOT RUN'/);
    assert.match(wrapper, /sourceCommit = \$head/);
    assert.match(wrapper, /Get-FileHash -Algorithm SHA256/);
    assert.doesNotMatch(wrapper, /Remove-Item|no-sandbox|RunAs/);
});


test('CEF managed navigation commands require a live dispatcher-owned view before native dispatch', () => {
    for (const name of ['GoBack', 'GoForward', 'Reload', 'Stop'])
        assert.match(cefView, new RegExp('public void ' + name + '\\(\\) \\{ RequireView\\(\\); InvalidateFixtureLoginContext\\(\\); CefNative\\.VeilCef' + name + '\\(NativeHandle\\);'));
    assert.match(cefView, /private void RequireView\(\)\s*\{\s*Dispatcher.VerifyAccess\(\);\s*if \(disposed \|\| hwnd == 0 \|\| NativeHandle == 0 \|\| CefNative.VeilCefClosed\(NativeHandle\) != 0\)/);
    assert.match(cefView, /get\s*\{\s*RequireView\(\);\s*return Math.Pow\(1.2, CefNative.VeilCefZoomLevel\(NativeHandle\)\);/);
    assert.match(cefView, /protected override void Dispose\(bool disposing\)[\s\S]*?disposed = true;\s*InvalidateFixtureLoginContext\(\);[\s\S]*?base.Dispose\(disposing\);/);
    assert.match(cefView, /onStarting = \(url, id, redirect\) =>\s*\{\s*if \(disposed\) return 1;/);
    assert.match(cefView, /onCompleted = \(id, success, canceled, code\) =>\s*\{\s*if \(disposed\) return;/);
});


test('CEF native navigation rejects credential URLs and invalidated callback decisions', () => {
    assert.match(cefNative, /!CefString\(&parts.username\).empty\(\) \|\| !CefString\(&parts.password\).empty\(\)/);
    assert.match(cefNative, /if \(sequence_ == \(std::numeric_limits<uint64_t>::max\)\(\)\) return true;/);
    assert.match(cefNative, /const auto expected_id = active_id_;\s*const auto starting = state_->before_browse;[\s\S]*?if \(state_->closing \|\| state_->before_browse != starting \|\|\s*active_id_ != expected_id \|\| active_url_ != url\) return true;\s*if \(canceled\)/);
    assert.match(cefNative, /if \(!state_->closing && active_id_ != 0 && frame->IsMain\(\) && frame->GetURL\(\) == active_url_\)/);
    assert.match(cefNative, /if \(!state_->closing && active_id_ != 0 && frame->IsMain\(\) && failed_url == active_url_\)/);
    assert.match(cefSmoke, /phase == -2 && blockedRedirect[\s\S]*?Native navigation refused non-HTTP redirect/);
});


test('CEF tab status publication is scoped to live tab and current navigation identity', () => {
    assert.match(cefTabbed, /private bool AcceptTabEvent\(Tab tab\) =>\s*!shuttingDown && !tab.Closing && ReferenceEquals\(tab.Owner, this\) && tabs.Contains\(tab\);/);
    assert.match(cefTabbed, /private void SetTabStatus\(Tab tab, string message\)\s*\{\s*if \(!AcceptTabEvent\(tab\)\) return;\s*tab.Status = message;\s*if \(ReferenceEquals\(active, tab\) && tab.InternalPage is null\) status.Text = message;/);
    assert.match(cefTabbed, /request.IsRedirected && tab.PendingNavigationId != request.NavigationId/);
    assert.match(cefTabbed, /!request.IsRedirected && request.NavigationId <= tab.LastNavigationId/);
    assert.match(cefTabbed, /private void OnTabNavigationCompleted\(Tab tab, EngineNavigationCompletedEventArgs completed\)\s*\{\s*if \(!AcceptTabEvent\(tab\) \|\| completed.NavigationId == 0 \|\|\s*tab.PendingNavigationId != completed.NavigationId\) return;\s*tab.PendingNavigationId = 0;/);
    assert.match(cefTabbed, /private void OnTabProcessFailed\(Tab tab, EngineProcessFailedEventArgs failure\)\s*\{\s*if \(!AcceptTabEvent\(tab\)\) return;\s*tab.PendingNavigationId = 0;\s*if \(tab.InternalPage is null\) ClearInternalTrail\(tab\);\s*if \(ReferenceEquals\(active, tab\)\) InvalidateFindUi\(\);\s*SetTabStatus\(tab, "CEF child process failed."\);/);
    assert.match(cefTabbed, /address.Text = tab.InternalPage \?\? tab.View.Source;\s*tab.LastSource = tab.View.Source;\s*status.Text = tab.InternalPage is null \? tab.Status : "Local development page.";\s*RenderInternalPage\(tab\);/);
    assert.match(cefTabbed, /SetTabStatus\(first, "Synthetic background status."\);[\s\S]*?Per-tab completion state and synthetic background status remained isolated/);
});


test('CEF popup denial feedback reads only selected live view and never adopts or replays the target', () => {
    assert.match(cefTabbed, /uint blocked = nativeLive && !shuttingDown \? CefNative.VeilCefPopupsBlocked\(active!.View.NativeHandle\) : 0;/);
    assert.match(cefTabbed, /popupNotice.Text = blocked == 0 \? "" : \$"Popups blocked in this tab: \{blocked\}";/);
    assert.match(cefTabbed, /popupNotice.Visibility = blocked == 0 \? Visibility.Collapsed : Visibility.Visible;/);
    assert.match(cefTabbed, /CefNative.VeilCefPopupsBlocked\(firstId\) != 1 \|\|\s*CefNative.VeilCefPopupsBlocked\(secondId\) != 0/);
    assert.match(cefTabbed, /Blocked popup count visible only for the owning tab; no extra native view/);
    assert.match(cefNative, /bool OnBeforePopup\([\s\S]*?\+\+state_->popups_blocked;\s*return true;/);
});


test('CEF secondary window events retain exact managed and native owner across replacement', () => {
    assert.match(cefSmoke, /if \(closing \|\| \(secondary is not null &&\s*\(!secondaryWindowClosed \|\| CefNative.VeilCefClosed\(secondaryHandle\) == 0\)\)\)/);
    assert.match(cefSmoke, /bool OwnsSecondary\(\) => ReferenceEquals\(secondary, second\) &&\s*ReferenceEquals\(secondaryWindow, secondWindow\);/);
    assert.match(cefSmoke, /bool AcceptSecondaryEvent\(\) => OwnsSecondary\(\) && !closing &&\s*!secondaryClosing && !secondaryWindowClosed && secondaryLoaded &&\s*secondaryHandle != 0 && second.NativeHandle == secondaryHandle &&\s*CefNative.VeilCefClosed\(secondaryHandle\) == 0;/);
    assert.match(cefSmoke, /if \(!AcceptSecondaryEvent\(\) \|\| pendingId == 0 \|\| pendingId != completed.NavigationId\) return;\s*pendingId = 0;/);
    assert.match(cefSmoke, /if \(!OwnsSecondary\(\)\) return;[\s\S]*?secondaryClosing = true;\s*pendingId = 0;\s*second.InvalidateFixtureLoginContext\(\);/);
    assert.match(cefSmoke, /second.Dispose\(\);\s*if \(OwnsSecondary\(\)\) secondaryWindowClosed = true;/);
    assert.match(cefSmoke, /retiredSecondaryCompletion\(new EngineNavigationCompletedEventArgs\(1, false, false,[\s\S]*?Retired secondary completion ignored after window replacement/);
});


test('CEF development find is bounded, serialized and tied to native view and document lifetime', () => {
    assert.match(cefNative, /CefRefPtr<CefFindHandler> GetFindHandler\(\) override/);
    assert.match(cefNative, /int find_cef_id = -1;\s*int last_find_cef_id = -1;/);
    assert.match(cefNative, /identifier <= state_->last_find_cef_id/);
    assert.match(cefNative, /state_->find_cef_id != -1 && state_->find_cef_id != identifier/);
    assert.match(cefNative, /if \(!final_update\) return;/);
    assert.match(cefNative, /if \(find_status == 0\) find_poisoned = true;/);
    assert.match(cefNative, /VeilCefStartFind\([\s\S]*?!fixture_enabled && !tabbed_development_enabled[\s\S]*?state->find_active \|\| state->find_poisoned[\s\S]*?state->find_cef_id = -1;[\s\S]*?Find\(CefString\(text\), backwards == 0, false, false\)/);
    assert.match(cefNative, /VeilCefEndFind\([\s\S]*?state->find_ticket != ticket\) return;[\s\S]*?state->InvalidateFind\(\);/);
    assert.match(cefView, /findInProgress \|\| string.IsNullOrWhiteSpace\(query\) \|\| query.Length > 256/);
    assert.match(cefView, /while \(!disposed && NativeHandle == id && loginContextEpoch == epoch/);
    assert.match(cefView, /if \(ticket != 0\) CefNative.VeilCefEndFind\(id, ticket\);/);
    assert.match(cefSmoke, /Native page find observed match, no match and independent view results/);
});


test('CEF development find UI scopes result publication to exact tab, query, navigation and request', () => {
    assert.match(cefTabbed, /window.PreviewKeyDown \+= async \(_, e\) =>[\s\S]*?e.Key == Key.F && Keyboard.Modifiers == ModifierKeys.Control/);
    assert.match(cefTabbed, /findQuery.TextChanged \+= \(_, _\) => InvalidateFindUi\(\);/);
    assert.match(cefTabbed, /private bool CanPublishFind\(FindRequest request\) =>[\s\S]*?ReferenceEquals\(currentFind, request\)[\s\S]*?ReferenceEquals\(active, request.Tab\)[\s\S]*?request.Tab.View.NativeHandle == request.ViewId[\s\S]*?request.Tab.LastNavigationId == request.NavigationId[\s\S]*?request.Tab.View.Source == request.Source && findQuery.Text == request.Query;/);
    assert.match(cefTabbed, /private void PublishFindResult\(FindRequest request, bool\? found\)\s*\{\s*if \(!CanPublishFind\(request\)\) return;/);
    assert.match(cefTabbed, /bool\? found = await tab.View.FindTextAsync\(request.Query, backwards\);\s*PublishFindResult\(request, found\);/);
    assert.match(cefTabbed, /findOpen.IsEnabled = nativeLive && !shuttingDown;/);
    assert.match(cefTabbed, /Find UI showed per-tab match results and discarded stale publication on switch, edit and close/);
});


test('CEF development zoom controls clamp requests and show actual selected-view readback', () => {
    assert.match(cefView, /!double.IsFinite\(value\) \|\| value < 0.5 \|\| value > 3.0/);
    assert.match(cefNative, /!std::isfinite\(level\) \|\| level < std::log\(0.5\) \/ std::log\(1.2\) - 1e-9/);
    assert.match(cefNative, /const auto state = LookupView\(id\);\s*if \(!CefCurrentlyOn\(TID_UI\) \|\| !browser \|\| !state \|\| state->closing/);
    assert.match(cefTabbed, /tab.View.ZoomFactor = reset \? 1.0 : Math.Clamp\(factor \+ delta, 0.5, 3.0\);/);
    assert.match(cefTabbed, /double zoom = nativeLive && !shuttingDown \? active!.View.ZoomFactor : double.NaN;/);
    assert.match(cefTabbed, /UpdateZoomPresentation\(zoomKnown \? Math.Round\(zoom \* 100\) : null\);/);
    assert.match(cefTabbed, /Zoom readback followed selected distinct-origin view and reset to 100 percent/);
});


test('CEF browser fullscreen is host-owned and page exit is a narrow observed operation', () => {
    assert.match(cefNative, /VeilCefExitPageFullscreen\(uint64_t id\)[\s\S]*?state->closing \|\| !state->page_fullscreen \|\|\s*!browser->GetHost\(\)->IsFullscreen\(\)\) return 0;[\s\S]*?browser->GetHost\(\)->ExitFullscreen\(false\);/);
    assert.match(cefView, /if \(CefNative.VeilCefExitPageFullscreen\(id\) == 0\) return false;[\s\S]*?while \(!disposed && NativeHandle == id && loginContextEpoch == epoch[\s\S]*?if \(IsPageFullScreen == false\) return true;/);
    assert.match(cefTabbed, /e.Key == Key.F11 && Keyboard.Modifiers == ModifierKeys.None/);
    assert.match(cefTabbed, /savedWindowStyle = window.WindowStyle;\s*savedWindowState = window.WindowState;\s*savedResizeMode = window.ResizeMode;/);
    assert.match(cefTabbed, /window.WindowStyle = savedWindowStyle;\s*window.ResizeMode = savedResizeMode;\s*window.WindowState = savedWindowState;/);
    assert.match(cefTabbed, /fullscreenControls.Children.Add\(fullscreenToggle\);\s*fullscreenControls.Children.Add\(pageFullscreenExit\);/);
    assert.match(cefTabbed, /bool exited = await tab.View.TryExitPageFullScreenAsync\(\);[\s\S]*?ReferenceEquals\(active, tab\)[\s\S]*?tab.View.NativeHandle == id && tab.LastNavigationId == navigation/);
    assert.match(cefTabbed, /Browser full screen restored host state without changing page full screen/);
});


test('CEF fixture bookmark library is bounded, local and restricted to live committed sources', () => {
    assert.match(cefTabbed, /private const int FixtureBookmarkLimit = 64;/);
    assert.match(cefTabbed, /url.Scheme == Uri.UriSchemeHttp && url.UserInfo.Length == 0 &&\s*url.Port == root.Port/);
    assert.match(cefTabbed, /private bool CanBookmark\(Tab tab\) =>[\s\S]*?AcceptTabEvent\(tab\) && ReferenceEquals\(active, tab\)[\s\S]*?tab.PendingNavigationId == 0 && tab.Status == "Page loaded." &&\s*IsFixtureBookmarkUrl\(tab.View.Source\);/);
    assert.match(cefTabbed, /if \(bookmarks.Any\(entry => entry.Url == source\)\) return;/);
    assert.match(cefTabbed, /!bookmarks.Contains\(entry\) \|\| !IsFixtureBookmarkUrl\(entry.Url\)\) return;\s*WithActive\(view => view.Navigate\(entry.Url\)\);/);
    assert.match(cefTabbed, /shuttingDown = true;\s*fixtureMigrationDestination.Retire\(\);\s*fixtureMigrationDialog\?\.Close\(\);\s*bookmarks.Clear\(\);\s*bookmarkList.Items.Clear\(\);/);
    assert.match(cefTabbed, /Fixture bookmarks used live committed sources, deduplicated and removed exact entries/);
});


test('CEF fixture history records only matching successful navigation and keeps bounded memory', () => {
    assert.match(cefTabbed, /private const int FixtureHistoryLimit = 128;/);
    assert.match(cefTabbed, /tab.PendingNavigationUrl = request.Uri;/);
    assert.match(cefTabbed, /string expectedUrl = tab.PendingNavigationUrl;\s*tab.PendingNavigationUrl = "";\s*RecordFixtureVisit\(tab, completed, expectedUrl\);/);
    assert.match(cefTabbed, /if \(!AcceptTabEvent\(tab\) \|\| !completed.IsSuccess \|\| completed.IsCanceled \|\|[\s\S]*?completed.NavigationId != tab.LastNavigationId[\s\S]*?tab.View.Source != expectedUrl \|\| !IsFixtureBookmarkUrl\(expectedUrl\)\) return;/);
    assert.match(cefTabbed, /visits.Any\(entry => entry.ViewId == id && entry.NavigationId == completed.NavigationId\)/);
    assert.match(cefTabbed, /if \(visits.Count > FixtureHistoryLimit\)[\s\S]*?visits.RemoveAt\(visits.Count - 1\)/);
    assert.match(cefTabbed, /bookmarkList.Items.Clear\(\);\s*ClearFixtureHistory\(\);/);
    assert.match(cefTabbed, /Failed HTTP navigation did not create a fixture visit/);
});


const libraryMutation = await readFile('apps/desktop/LibraryMutation.cs', 'utf8');
const collectionMutation = await readFile('apps/desktop/CollectionMutation.cs', 'utf8');
test('engine-neutral library edit rechecks authorization and restores on failed commit', () => {
    assert.match(libraryMutation, /CollectionMutation.TryCommit\(entries, folders, authorized, change,\s*\(\) => folders is null \|\| BookmarkPolicy.Valid\(folders, entries\), save\);/);
    assert.match(collectionMutation, /if \(!authorized\(\)\) return false;[\s\S]*?var previous = entries.ToArray\(\);[\s\S]*?change\(\);[\s\S]*?committed = valid\(\) && authorized\(\) && save\(\);/);
    assert.match(collectionMutation, /finally\s*\{\s*if \(!committed\)[\s\S]*?entries.AddRange\(previous\);[\s\S]*?auxiliary.AddRange\(previousAuxiliary\);/);
    assert.match(session, /internal bool TrySaveLibrary\(Func<bool> authorized, bool captureTabs = false\)\s*\{\s*libraryDispatcher.VerifyAccess\(\);[\s\S]*?IsPrivate \|\| IsEnding \|\| EngineLost \|\| !EngineHost.IsReady \|\| persistentStatePath is null \|\|\s*!authorized\(\)\) return false;[\s\S]*?Data.Save\(persistentStatePath\);/);
    assert.match(browser, /bool SaveLibrary\(\) => session.TrySaveLibrary\(CanEditLibrary\);/);
    assert.match(browser, /LibraryMutation.TryCommit\(data.Bookmarks, data.BookmarkFolders, Authorized,[\s\S]*?session.TrySaveLibrary\(Authorized\)/);
});


test('automatic history commits once through the shared session boundary', () => {
    assert.match(browser, /if \(tab.CompletedNavigationId == args.NavigationId\) return;\s*tab.CompletedNavigationId = args.NavigationId;/);
    assert.match(browser, /bool historyEligible = !session.IsPrivate && args.IsSuccess && IsWebUrl\(completedUrl\) &&\s*completedUrl == tab.EngineView.Source;/);
    assert.match(browser, /bool Authorized\(\) => !session.IsPrivate && AcceptTabEvents\(tab\) &&\s*Tabs.Items.Contains\(tab.Item\)[\s\S]*?tab.NavigationEpoch == completedEpoch &&\s*tab.Url == completedUrl && tab.EngineView.Source == completedUrl;/);
    assert.match(browser, /historySaved = LibraryMutation.TryCommit\(data.History, null, Authorized,[\s\S]*?session.TrySaveLibrary\(Authorized, captureTabs: true\)\);\s*if \(historySaved\) RefreshHistoryLibraries\(\);/);
    assert.match(browser, /if \(!historyEligible\) SaveTabs\(\);/);
    assert.match(session, /if \(captureTabs\) CaptureOpenTabs\(\);\s*if \(!authorized\(\) \|\| IsPrivate \|\| IsEnding \|\| EngineLost \|\| !EngineHost.IsReady \|\|\s*persistentStatePath is null\) return false;\s*Data.Save\(persistentStatePath\);/);
    assert.match(session, /private bool CaptureOpenTabs\(\)\s*\{\s*if \(IsPrivate \|\| TabTransferDepth != 0\) return false;[\s\S]*?if \(open.Count == 0 \|\| open.Any\(window => window.IsRestoring\)\) return false;/);
});


const layoutData = await readFile('apps/desktop/BrowserData.cs', 'utf8');
test('combined history and tab layout commit restores prior layout on refusal or exception', () => {
    assert.match(session, /return captureTabs \? Data\.TryCommitTabLayout\(Commit\) : Commit\(\);/);
    assert.match(layoutData, /var previous = \(Tabs, Selected, PinnedCount, Windows\);[\s\S]*?committed = commit\(\);[\s\S]*?finally\s*\{\s*if \(!committed\)\s*\(Tabs, Selected, PinnedCount, Windows\) = previous;/);
    assert.match(session, /var additional = open.Count == 1 \? null :[\s\S]*?\.ToList\(\);[\s\S]*?\(Data.Tabs, Data.Selected, Data.PinnedCount, Data.Windows\) =\s*\(tabs, selected, pinned, additional\);/);
});



test('ordinary tab save rolls back incomplete or failed layouts and reports actual crash save result', () => {
    const save = session.slice(session.indexOf('internal bool Save()'), session.indexOf('private bool CaptureOpenTabs()'));
    assert.match(save, /libraryDispatcher\.VerifyAccess\(\);\s*if \(IsPrivate \|\| IsEnding \|\| TabTransferDepth != 0 \|\| persistentStatePath is null\) return false;/);
    assert.match(save, /return Data\.TryCommitTabLayout\(\(\) =>\s*\{\s*if \(!CaptureOpenTabs\(\) \|\| IsEnding\) return false;\s*Data\.Save\(persistentStatePath\);\s*return true;/);
    assert.doesNotMatch(save, /if \([^)]*EngineLost/);
    assert.match(browser, /session\.EngineLost = true;\s*bool saved = false;\s*try \{ saved = session\.MainSession\.Save\(\); \}[\s\S]*?session\.IsEnding = true;/);
    assert.match(browser, /internal void PrepareForProtectedShutdown\(\)\s*\{\s*try \{ session\.Save\(\); \}\s*finally \{ session\.IsEnding = true; \}/);
});



test('search preferences use session-owned persistence and publish only after the paired commit', () => {
    assert.match(layoutData, /if \(!SearchPolicy.IsKnown\(engine\) \|\| !authorized\(\)\) return false;\s*var previous = \(SearchEngine, LocalAddressSuggestions\);[\s\S]*?SearchEngine = engine == SearchPolicy.Default \? null : engine;\s*LocalAddressSuggestions = localSuggestions \? null : false;\s*committed = authorized\(\) && save\(\);[\s\S]*?if \(!committed\)\s*\(SearchEngine, LocalAddressSuggestions\) = previous;/);
    assert.match(session, /internal bool TryCommitSearchSettings\([^)]*\)\s*\{\s*libraryDispatcher.VerifyAccess\(\);\s*bool Authorized\(\) => !IsPrivate && !IsEnding && !EngineLost && EngineHost.IsReady &&\s*persistentStatePath is not null && authorized\(\);[\s\S]*?return Data.TryCommitSearchSettings\(engine, localSuggestions, Authorized,\s*\(\) => TrySaveLibrary\(Authorized\)\);/);
    assert.match(search, /bool Authorized\(\) => SettingsReady\(\) && IsActive && session.SettingsUiOpen && session.PermissionUiOpen;\s*if \(!session.TryCommitSearchSettings\(dialog.Engine, dialog.LocalSuggestions, Authorized\)\)[\s\S]*?return;\s*\}\s*foreach \(var window in session.Windows.ToArray\(\)\)/);
    assert.doesNotMatch(search, /\bdata\.Save\(|\bdata\.(?:SearchEngine|LocalAddressSuggestions)\s*=(?!=)/);
});



test('site permission edits commit a validated detached rule set through the shared profile boundary', () => {
    assert.match(layoutData, /if \(!authorized\(\)\) return false;\s*var candidate = rules.ToList\(\);\s*if \(!SitePermissionPolicy.ValidRules\(candidate\)\) return false;\s*var previous = SitePermissions;[\s\S]*?SitePermissions = candidate.Count == 0 \? null : candidate;\s*committed = authorized\(\) && save\(\);[\s\S]*?if \(!committed\) SitePermissions = previous;/);
    assert.match(session, /internal bool TryCommitSitePermissions\([^)]*\)\s*\{\s*libraryDispatcher.VerifyAccess\(\);\s*bool Authorized\(\) => !IsPrivate && !IsEnding && !EngineLost && EngineHost.IsReady &&\s*persistentStatePath is not null && authorized\(\);\s*return Data.TryCommitSitePermissions\(rules, Authorized,\s*\(\) => TrySaveLibrary\(Authorized\)\);/);
    assert.match(permissions, /bool Authorized\(\) => SettingsReady\(\) && IsActive && session.PermissionUiOpen;\s*if \(!session.TryCommitSitePermissions\(dialog.Result, Authorized\)\)[\s\S]*?return;\s*\}\s*Status.Text = "사이트 권한을 저장했습니다/);
    assert.doesNotMatch(permissions, /\bdata\.Save\(|\bdata\.SitePermissions\s*=(?!=)/);
});



test('CEF fixture shares the library transaction but never obtains a persistent writer', () => {
    assert.match(cefTabbed, /libraryLifetime.TryCommit\(entries, authorized, change, valid, static \(\) => true\);/);
    assert.match(cefTabbed, /if \(!CommitFixtureEdit\(bookmarks,[\s\S]*?\) return;\s*bookmarkList.Items.Add\(entry\);/);
    assert.match(cefTabbed, /if \(!CommitFixtureEdit\(visits, Authorized,[\s\S]*?\) return;\s*visitList.Items.Insert\(0, visit\);/);
    assert.match(cefTabbed, /if \(shuttingDown\) visits.Clear\(\);\s*else if \(!CommitFixtureEdit\(visits,/);
    assert.doesNotMatch(collectionMutation, /\b(?:File|Directory|Path|BrowserSession|ProtectedProfileSession)\./);
});



const cefLibraryLifetime = await readFile('apps/desktop/Engine/CefLibraryLifetime.cs', 'utf8');
test('CEF library lifetime is terminal on session loss and cannot authorize a protected runtime', () => {
    assert.match(cefLibraryLifetime, /if \(Environment.CurrentManagedThreadId != ownerThread \|\| IsRevoked\) return false;[\s\S]*?if \(lifetimeCurrent\(\) && !IsRevoked\) return true;[\s\S]*?Revoke\(\);\s*return false;/);
    assert.match(cefLibraryLifetime, /if \(Environment.CurrentManagedThreadId != ownerThread \|\| editing \|\| IsRevoked\) return false;[\s\S]*?CollectionMutation.TryCommit\(entries,\s*\(\) => Current\(\) && authorized\(\) && !IsRevoked,\s*change, valid, \(\) => Current\(\) && save\(\)\);/);
    assert.match(cefLibraryLifetime, /finally \{ editing = false; \}/);
    assert.match(cefTabbed, /libraryLifetime = new CefLibraryLifetime\(\(\) => this.fixture is not null && !shuttingDown && engine.IsReady\);/);
    assert.match(cefTabbed, /libraryLifetime.Revoke\(\);\s*shuttingDown = true;\s*fixtureMigrationDestination.Retire\(\);\s*fixtureMigrationDialog\?\.Close\(\);\s*bookmarks.Clear\(\);/);
    assert.doesNotMatch(cefLibraryLifetime, /\b(?:File|Directory|Path|ProtectedProfileSession|CefPreparationLease)\./);
});



const protectedLibraryAuthority = await readFile('apps/desktop/Engine/CefProtectedLibraryAuthority.cs', 'utf8');
test('prospective CEF persistence binds exact generation, retained leases and protected volume without admitting runtime', () => {
    assert.match(protectedLibraryAuthority, /ReferenceEquals\(generation, current.Generation\) &&\s*ReferenceEquals\(runtimeLease, current.RuntimeLease\) &&\s*ReferenceEquals\(profileLease, current.ProfileLease\)/);
    assert.match(protectedLibraryAuthority, /current.AuthenticatedOwner && current.RuntimeAdmitted &&\s*current.ProfileLeaseCurrent && current.RuntimeLeaseCurrent && !current.LockRequested/);
    assert.match(protectedLibraryAuthority, /current.Volume is \{ FullyEncrypted: true, ProtectionOn: true, Unlocked: true, ProtectorPresent: true \} volume &&\s*string.Equals\(volumeGuid, volume.VolumeGuid, StringComparison.OrdinalIgnoreCase\)/);
    assert.match(protectedLibraryAuthority, /lifetime = new CefLibraryLifetime\(Current\);/);
    assert.match(protectedLibraryAuthority, /lifetime.TryCommit\(entries, authorized, change, valid, save\);/);
    assert.doesNotMatch(protectedLibraryAuthority, /\b(?:File|Directory|Path|ProtectedProfileSession|CefPreparationLease)\./);
    assert.doesNotMatch(cefTabbed, /\bCefProtectedLibraryAuthority\b/);
    assert.doesNotMatch(browser, /\bCefProtectedLibraryAuthority\b/);
});



test('prospective CEF staged publication rechecks authority and discards only uncommitted work', () => {
    assert.match(cefLibraryLifetime, /stage\(\);\s*if \(!Current\(\) \|\| !authorized\(\) \|\| IsRevoked \|\| !valid\(\) \|\| !Current\(\)\) return false;\s*published = publish\(\);[\s\S]*?return published;/);
    assert.match(cefLibraryLifetime, /finally\s*\{\s*if \(!published\)\s*\{\s*try \{ discard\(\); \}[\s\S]*?Revoke\(\);/);
    assert.match(protectedLibraryAuthority, /lifetime.TryCommitStaged\(entries, authorized, change, valid, stage, publish, discard\);/);
    assert.doesNotMatch(cefTabbed, /\bTryCommitStaged\b/);
});



test('CEF development navigation shortcuts retain live tab identity and stop does not invent completion', () => {
    assert.match(cefTabbed, /case Key.L:[\s\S]*?address.Focus\(\); address.SelectAll\(\);[\s\S]*?case Key.T: AddTab\(\);[\s\S]*?case Key.W:[\s\S]*?RequestClose\(tab\);[\s\S]*?case Key.Tab: SelectRelativeTab\(1\);/);
    assert.match(cefTabbed, /modifiers == \(ModifierKeys.Control \| ModifierKeys.Shift\) && key == Key.Tab[\s\S]*?SelectRelativeTab\(-1\)/);
    assert.match(cefTabbed, /var available = tabs.Where\(candidate => !candidate.Closing\).ToList\(\);[\s\S]*?\(index \+ direction \+ available.Count\) % available.Count;[\s\S]*?Select\(available\[next\]\);/);
    assert.match(cefTabbed, /private bool StopActiveNavigation\(\)\s*\{\s*if \(active is not \{ \} tab \|\| !CanStopNavigation\(tab\)\) return false;[\s\S]*?WithActive\(view => view.Stop\(\)\);\s*return true;\s*\}/);
    assert.match(cefTabbed, /private bool CanStopNavigation\(Tab tab\) =>\s*AcceptTabEvent\(tab\) && ReferenceEquals\(active, tab\) && tab.PendingNavigationId != 0 &&[\s\S]*?CefNative.VeilCefClosed\(tab.View.NativeHandle\) == 0;/);
    const stopBody = cefTabbed.slice(cefTabbed.indexOf('private bool StopActiveNavigation()'), cefTabbed.indexOf('private bool CanStopNavigation('));
    assert.doesNotMatch(stopBody,/PendingNavigationId\s*=|SetTabStatus|NavigationCompleted/);
    assert.match(cefTabbed, /stop.IsEnabled = active is \{ \} selected && CanStopNavigation\(selected\);/);
    assert.match(cefTabbed, /Navigation shortcuts cycled live tabs without replacing native views; idle stop refused/);
});


test('CEF native keyboard commands use opt-in view-bound deferred host dispatch', () => {
    assert.match(cefNative, /constexpr int ShortcutCommand\(int key, unsigned modifiers\)[\s\S]*?EVENTFLAG_ALTGR_DOWN[\s\S]*?static_assert\(ShortcutCommand\('L', EVENTFLAG_CONTROL_DOWN \| EVENTFLAG_ALTGR_DOWN\) == 0\)/);
    assert.match(cefNative, /GetKeyboardHandler\(\) override \{ return this; \}[\s\S]*?OnPreKeyEvent\([\s\S]*?state_->closing \|\| !state_->browser_shortcut[\s\S]*?event.type != KEYEVENT_RAWKEYDOWN[\s\S]*?if \(!command\) return false;[\s\S]*?EVENTFLAG_IS_REPEAT[\s\S]*?return state_->browser_shortcut\(state_->id, command\) != 0;/);
    assert.match(cefNative, /void DetachCallbacks\(\)[\s\S]*?browser_shortcut = nullptr;/);
    assert.match(cefNative, /int VeilCefSetBrowserShortcut\(uint64_t id, HWND parent, BrowserShortcut callback\)[\s\S]*?state->parent != parent \|\| state->closing\) return 0;[\s\S]*?state->browser_shortcut = callback;/);
    assert.match(cefView, /onBrowserShortcut = \(id, command\) =>[\s\S]*?!Dispatcher.CheckAccess\(\) \|\| disposed[\s\S]*?NativeHandle != id[\s\S]*?!Enum.IsDefined\(typeof\(CefDevelopmentShortcut\), command\)[\s\S]*?BrowserShortcutRequested\?\.Invoke/);
    assert.match(cefView, /if \(BrowserShortcutRequested is not null &&\s*CefNative.VeilCefSetBrowserShortcut\(NativeHandle, hwnd, onBrowserShortcut\) == 0\)/);
    assert.match(cefTabbed, /view.BrowserShortcutRequested = command => CurrentTabOwner\(tab\)\?\.QueueNativeShortcut\(tab, command\) == true;/);
    assert.match(cefTabbed, /window.Deactivated \+= \(_, _\) => shortcutEpoch = new\(\);/);
    assert.match(cefTabbed, /if \(!ReferenceEquals\(active, tab\)\)\s*\{\s*shortcutEpoch = new\(\);/);
    assert.match(cefTabbed, /private bool QueueNativeShortcut\(Tab tab, CefDevelopmentShortcut command\)[\s\S]*?!window.IsActive \|\| !AcceptTabEvent\(tab\) \|\| !ReferenceEquals\(active, tab\)[\s\S]*?if \(nativeShortcutQueued\) return true;[\s\S]*?var epoch = shortcutEpoch;[\s\S]*?window.Dispatcher.BeginInvoke\(DispatcherPriority.Input,[\s\S]*?!ReferenceEquals\(epoch, shortcutEpoch\)[\s\S]*?tab.View.NativeHandle != id[\s\S]*?switch \(command\)[\s\S]*?finally \{ nativeShortcutQueued = false; \}/);
    assert.match(cefTabbed, /tab.Closing = true;\s*tab.View.BrowserShortcutRequested = null;/);
    assert.match(cefTabbed, /case CefDevelopmentShortcut.Escape:\s*if \(tab.View.IsPageFullScreen == true\) await ExitActivePageFullscreenAsync\(\);[\s\S]*?else StopActiveNavigation\(\);/);
});


test('CEF development tab management keeps HWNDs parented and uses normal close lifecycle', () => {
    assert.match(cefTabbed,/tab.Header.Click \+= \(_, _\) => CurrentTabOwner\(tab\)\?\.Select\(tab\);/);
    assert.match(cefTabbed,/private static void AttachTabMenu\(Tab tab\)[\s\S]*?left.IsEnabled = owner\?\.CanMoveTab\(tab, -1\) == true;[\s\S]*?right.IsEnabled = owner\?\.CanMoveTab\(tab, 1\) == true;[\s\S]*?closeOthers.Click \+= \(_, _\) => CurrentTabOwner\(tab\)\?\.CloseOtherTabs\(tab\);[\s\S]*?MouseButton.Middle[\s\S]*?owner.RequestClose\(tab\);/);
    assert.match(cefTabbed,/private bool CanMoveTab\(Tab tab, int direction\)[\s\S]*?!AcceptTabEvent\(tab\) \|\| direction is not \(1 or -1\)[\s\S]*?target >= 0 && target < tabs.Count && !tabs\[target\].Closing/);
    const move = cefTabbed.slice(cefTabbed.indexOf('private bool MoveTab('), cefTabbed.indexOf('private void CloseOtherTabs('));
    assert.match(move,/if \(!CanMoveTab\(tab, direction\)\) return false;\s*return MoveTabTo\(tab, tabs\[tabs.IndexOf\(tab\) \+ direction\]\);/);
    assert.match(move,/private bool MoveTabTo\(Tab tab, Tab destination\)[\s\S]*?!AcceptTabEvent\(tab\) \|\| !AcceptTabEvent\(destination\) \|\| ReferenceEquals\(tab, destination\)[\s\S]*?Any\(item => item.Closing\)\)\s*return false;[\s\S]*?shortcutEpoch = new\(\);\s*tabs.RemoveAt\(index\);\s*tabs.Insert\(target, tab\);\s*strip.Children.Remove\(tab.Header\);\s*strip.Children.Insert\(target, tab.Header\);/);
    assert.doesNotMatch(move,/pages\.Children|\.Dispose\(|CreateView\(|\.Navigate\(|Select\(/);
    assert.match(cefTabbed,/private void CloseOtherTabs\(Tab keep\)\s*\{\s*if \(!AcceptTabEvent\(keep\)\) return;\s*Select\(keep\);\s*foreach \(var tab in tabs.ToArray\(\)\)\s*if \(!ReferenceEquals\(tab, keep\) && !tab.Closing\) RequestClose\(tab\);/);
    assert.match(cefTabbed,/private Tab\? AdjacentTab\(int removedIndex\) =>\s*tabs.Skip\(removedIndex\).FirstOrDefault\(candidate => !candidate.Closing\) \?\?\s*tabs.Take\(removedIndex\).LastOrDefault\(candidate => !candidate.Closing\);/);
    assert.match(cefTabbed,/int removedIndex = tabs.IndexOf\(tab\);\s*tabs.RemoveAt\(removedIndex\);[\s\S]*?var next = AdjacentTab\(removedIndex\);/);
    assert.match(cefTabbed,/Tab header reorder preserved both HWND identities and active navigation/);
    assert.match(cefTabbed,/Close other tabs retained the selected view and requested normal closure/);
});


test('CEF tab drag uses captured header mouse gestures and rejects non-tab drops', () => {
    assert.match(cefTabbed, /AttachTabMenu\(tab\);\s*AttachTabDrag\(tab\);/);
    assert.match(cefTabbed, /PreviewMouseLeftButtonDown \+= [\s\S]*?CurrentTabOwner\(tab\) is not \{ \} owner \|\| !owner.window.IsActive[\s\S]*?gestureEpoch = owner.shortcutEpoch;\s*origin = e.GetPosition\(owner.strip\);/);
    assert.match(cefTabbed, /PreviewMouseMove \+= [\s\S]*?!tab.Header.IsMouseCaptured[\s\S]*?e.LeftButton != MouseButtonState.Pressed[\s\S]*?dragging \|= ExceedsTabDragThreshold/);
    assert.match(cefTabbed, /void ResetGesture\(\)[\s\S]*?gestureOwner = null;\s*gestureEpoch = null;\s*origin = null;\s*dragging = false;[\s\S]*?LostMouseCapture \+= \(_, _\) => ResetGesture\(\);/);
    assert.match(cefTabbed, /PreviewMouseLeftButtonUp \+= [\s\S]*?ReferenceEquals\(CurrentTabOwner\(tab\), owner\)[\s\S]*?ReferenceEquals\(gestureEpoch, owner.shortcutEpoch\)[\s\S]*?if \(!moved\) return;[\s\S]*?e.Handled = true;\s*tab.Header.ReleaseMouseCapture\(\);[\s\S]*?!ReferenceEquals\(CurrentTabOwner\(tab\), owner\)[\s\S]*?owner.TabAtDropPosition\(position\) is \{ \} target\) owner.MoveTabTo\(tab, target\);/);
    assert.match(cefTabbed, /Math.Abs\(current.X - start.X\) >= SystemParameters.MinimumHorizontalDragDistance \|\|\s*Math.Abs\(current.Y - start.Y\) >= SystemParameters.MinimumVerticalDragDistance/);
    assert.match(cefTabbed, /private Tab\? TabAtDropPosition\(Point point\)[\s\S]*?!strip.IsVisible[\s\S]*?point.X >= strip.ActualWidth\) return null;[\s\S]*?!AcceptTabEvent\(candidate\) \|\| !candidate.Header.IsVisible[\s\S]*?candidate.Header.TranslatePoint[\s\S]*?candidate.Header.ActualWidth[\s\S]*?candidate.Header.ActualHeight[\s\S]*?return candidate;[\s\S]*?return null;/);
    assert.doesNotMatch(cefTabbed, /DragDrop\.DoDragDrop|new DataObject/);
    assert.match(cefTabbed, /MoveTabTo\(second, second\) \|\| !MoveTabTo\(second, first\)[\s\S]*?Tab drag reorder target preserved both native views and rejected self drop/);
});


test('CEF development windows share a single session and drain only their own views', () => {
    assert.match(cefTabbed, /private sealed class DevelopmentSession[\s\S]*?ShutdownMode\.OnExplicitShutdown[\s\S]*?readonly CefDevelopmentEngine Engine = new\(\);/);
    assert.match(cefTabbed, /internal bool CanAddView\s*\{\s*get\s*\{\s*var limit = CefNative\.VeilCefViewLimit\(\);\s*int reserved = 0;\s*foreach \(var host in hosts\) reserved \+= host\.tabs\.Count \+ host\.retired\.Count;\s*return reserved < limit && CefNative\.VeilCefLiveViewCount\(\) < limit;/);
    assert.match(cefTabbed, /HasWindowSlot => hosts\.Count < WindowLimit;\s*internal bool CanOpenWindow => HasWindowSlot && CanAddView;/);
    assert.match(cefTabbed, /Engine\.InitializeAsync\(CefDevelopmentEngine\.FixtureProfile, NetworkSettings\.Standard\)[\s\S]*?root = new TabbedDevelopmentHost\(this, fixture\);\s*hosts\.Add\(root\);/);
    assert.match(cefTabbed, /if \(!hosts\.Contains\(source\) \|\| source\.shuttingDown \|\| !CanOpenWindow\) return null;\s*var next = new TabbedDevelopmentHost\(this, null\);\s*hosts\.Add\(next\);[^\n]*\n\s*next\.window\.Show\(\);/);
    assert.match(cefTabbed, /private CefDevelopmentEngine engine => session\.Engine;/);
    assert.match(cefTabbed, /if \(shuttingDown \|\| !session\.CanAddView\) return null;/);
    assert.match(cefTabbed, /if \(session\.IsFixture\)[\s\S]*?window\.ShowActivated = window\.ShowInTaskbar = false;/);
    assert.match(cefTabbed, /CefNative\.VeilCefPump\(\);\s*tickHosts.AddRange\(hosts\);\s*foreach \(var host in tickHosts\)\s*if \(!host\.windowClosed\) host\.Tick\(\);\s*hosts\.RemoveAll\(static host => host\.windowClosed\);\s*Engine\.ReapReleasedViews\(\);/);
    assert.equal((cefTabbed.match(/CefNative\.VeilCefPump\(\);/g) ?? []).length, 1);
    assert.match(cefTabbed, /if \(shuttingDown && tabs\.Count == 0 && retired\.Count == 0\)\s*\{\s*allowWindowClose = true;\s*if \(!windowClosed\) window\.Close\(\);\s*return;\s*\}/);
    assert.match(cefTabbed, /if \(!IsFixture \|\| !ReferenceEquals\(source, root\)\) return;\s*foreach \(var host in hosts\.ToArray\(\)\)\s*if \(!ReferenceEquals\(host, source\)\) host\.BeginShutdown\(\);/);
    assert.match(cefTabbed, /fixtureChild = session\.OpenWindow\(this\);[\s\S]*?fixtureChild\.window\.Close\(\);[\s\S]*?!session\.Contains\(closedChild\) && CefNative\.VeilCefClosed\(fixtureChildId\) != 0[\s\S]*?Closing a second window drained its native view and preserved the first window/);
});


test('CEF window reparent probe observes exact HWND identity without transferring tab ownership', () => {
    assert.match(cefView, /internal bool HasObservedWindowParent\(ulong id, nint child, Window expectedWindow\)[\s\S]*?NativeHandle == id && hwnd == child && Handle == child &&[\s\S]*?CefNative\.IsWindow\(child\) && CefNative\.IsWindow\(parent\) &&\s*CefNative\.GetParent\(child\) == parent &&\s*PresentationSource\.FromVisual\(this\) is HwndSource source && source\.Handle == parent;/);
    assert.match(cefTabbed, /private bool ProbeFixtureWindowReparent\(TabbedDevelopmentHost source, Tab tab\)[\s\S]*?if \(fixture is null \|\| !session\.IsFixture[\s\S]*?source\.fixture is not null[\s\S]*?tab\.PendingNavigationId != 0[\s\S]*?return false;/);
    const probe = cefTabbed.slice(cefTabbed.indexOf('private bool ProbeFixtureWindowReparent('), cefTabbed.indexOf('private bool AcceptTabEvent('));
    assert.match(probe, /if \(!tab\.View\.HasObservedWindowParent\(id, child, source\.window\)\) return false;/);
    assert.match(probe, /element\.Visibility = Visibility\.Hidden;\s*source\.pages\.Children\.Remove\(element\);\s*pages\.Children\.Add\(element\);\s*observed = tab\.View\.HasObservedWindowParent\(id, child, window\)/);
    assert.match(probe, /finally\s*\{\s*if \(pages\.Children\.Contains\(element\)\) pages\.Children\.Remove\(element\);\s*if \(!source\.pages\.Children\.Contains\(element\)\) source\.pages\.Children\.Add\(element\);\s*element\.Visibility = visibility;/);
    assert.match(probe, /return observed && tab\.View\.HasObservedWindowParent\(id, child, source\.window\)[\s\S]*?CefNative\.VeilCefLiveViewCount\(\) == live[\s\S]*?!tabs\.Contains\(tab\) && source\.tabs\.Contains\(tab\);/);
    assert.doesNotMatch(probe, /VeilCefPump\(|await\b|\.Dispose\(|CreateView\(|\.Navigate\(|SetParent\(|tabs\.(?:Add|Remove|Insert)\(/);
    assert.match(cefTabbed, /phase == 106[\s\S]*?!ProbeFixtureWindowReparent\(fixtureChild, movingTab\)[\s\S]*?phase = 107;[\s\S]*?phase == 107[\s\S]*?!restoredTab\.View\.HasObservedWindowParent\(fixtureChildId, fixtureChildHwnd, fixtureChild\.window\)[\s\S]*?Offscreen HWND reparent round trip preserved native view and loaded page/);
});


test('CEF tab callbacks resolve the current owner and refuse detached tabs', () => {
    assert.match(cefTabbed, /internal TabbedDevelopmentHost\? Owner = owner;/);
    assert.match(cefTabbed, /var tab = new Tab\(view, header, this\);\s*AttachTabEvents\(tab\);\s*AttachTabMenu\(tab\);\s*AttachTabDrag\(tab\);/);
    assert.match(cefTabbed, /private static TabbedDevelopmentHost\? CurrentTabOwner\(Tab tab\) =>\s*tab.Owner is \{ \} owner && owner.window.Dispatcher.CheckAccess\(\) &&\s*owner.AcceptTabEvent\(tab\) \? owner : null;/);
    assert.match(cefTabbed, /private static void AttachTabEvents\(Tab tab\)[\s\S]*?if \(CurrentTabOwner\(tab\) is \{ \} owner\) owner.OnTabNavigationStarting\(tab, request\);\s*else request.Cancel = true;/);
    assert.match(cefTabbed, /view.NavigationCompleted \+= \(_, completed\) => CurrentTabOwner\(tab\)\?\.OnTabNavigationCompleted\(tab, completed\);/);
    assert.match(cefTabbed, /view.SourceChanged \+= [\s\S]*?CurrentTabOwner\(tab\) is \{ \} owner && ReferenceEquals\(owner.active, tab\)[\s\S]*?owner.InvalidateFindUi\(\);/);
    assert.match(cefTabbed, /view.ProcessFailed \+= \(_, failure\) => CurrentTabOwner\(tab\)\?\.OnTabProcessFailed\(tab, failure\);/);
    assert.match(cefTabbed, /private void RequestClose\(Tab tab\)\s*\{\s*if \(tab.Closing \|\| !ReferenceEquals\(tab.Owner, this\) \|\| !tabs.Contains\(tab\)\) return;/);
    assert.match(cefTabbed, /tabs.RemoveAt\(removedIndex\);\s*tab.Owner = null;/);
    assert.match(cefTabbed, /first.Owner = null;[\s\S]*?first.Header.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?refused = CurrentTabOwner\(first\) is null && !AcceptTabEvent\(first\) && active == second;[\s\S]*?finally \{ first.Owner = this; \}[\s\S]*?Tab callbacks refused missing owner and selected through current owner/);
    assert.match(cefTabbed, /CurrentTabOwner\(movingTab\) != fixtureChild \|\| AcceptTabEvent\(movingTab\) \|\|\s*fixtureChild.AcceptTabEvent\(first!\)/);
});


test('CEF fixture transfer commits owner only after native identity and restores on failure', () => {
    const transfer = cefTabbed.slice(cefTabbed.indexOf('private TransferOutcome TryFixtureTabTransfer('), cefTabbed.indexOf('// Offscreen test only. The source remains'));
    assert.match(transfer, /if \(fixture is null \|\| !session.IsFixture[\s\S]*?ReferenceEquals\(source, destination\)[\s\S]*?!source.IsTransferIdle\(\) \|\| !destination.IsTransferIdle\(\)[\s\S]*?return TransferOutcome.Rejected;/);
    assert.match(transfer, /if \(!tab.View.HasObservedWindowParent\(id, hwnd, source.window\)\) return TransferOutcome.Rejected;/);
    assert.match(transfer, /bool Preserved\(TabbedDevelopmentHost owner\) =>[\s\S]*?tab.View.HasObservedWindowParent\(id, hwnd, owner.window\)[\s\S]*?tab.LastNavigationId == navigation && tab.PendingNavigationId == 0[\s\S]*?CefNative.VeilCefLiveViewCount\(\) == live;/);
    assert.match(transfer, /tab.Owner = null;\s*try[\s\S]*?source.tabs.RemoveAt\(tabIndex\);[\s\S]*?destination.tabs.Add\(tab\);\s*if \(!Preserved\(destination\) \|\| forceRollback\)[\s\S]*?tab.Owner = destination;[\s\S]*?CurrentTabOwner\(tab\) != destination[\s\S]*?return TransferOutcome.Moved;/);
    assert.match(transfer, /catch \(Exception error\)[\s\S]*?tab.Owner = null;[\s\S]*?destination.tabs.Remove\(tab\);\s*if \(!source.tabs.Contains\(tab\)\) source.tabs.Insert\(tabIndex, tab\);[\s\S]*?source.pages.Children.Insert\(pageIndex, element\);[\s\S]*?source.strip.Children.Insert\(headerIndex, tab.Header\);[\s\S]*?tab.Owner = source;[\s\S]*?source.RestoreTransferSelection\(sourceSelection\);[\s\S]*?destination.RestoreTransferSelection\(destinationSelection\);[\s\S]*?return TransferOutcome.RolledBack;/);
    assert.match(transfer, /finally\s*\{\s*tab.Owner = source;\s*tab.View.InvalidateFixtureLoginContext\(\);\s*\}[\s\S]*?return TransferOutcome.RecoveryFailed;/);
    assert.doesNotMatch(transfer, /VeilCefPump\(|await\b|\.Dispose\(|CreateView\(|\.Navigate\(|SetParent\(/);
    assert.match(cefTabbed, /private bool IsTransferIdle\(\) =>[\s\S]*?!pageExitPending && !findInFlight && !nativeShortcutQueued && retired.Count == 0[\s\S]*?item.Header.ContextMenu\?\.IsOpen != true && item.PendingNavigationId == 0/);
    assert.match(cefTabbed, /TryFixtureTabTransfer\(fixtureChild, fixtureChild, restoredTab\) != TransferOutcome.Rejected[\s\S]*?forceRollback: true\) != TransferOutcome.RolledBack[\s\S]*?Fixture transfer refusal and forced rollback restored original owner and selection/);
    assert.match(cefTabbed, /phase == 108[\s\S]*?CurrentTabOwner\(transferredTab\) != this[\s\S]*?transferredTab.Header.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?Fixture live tab transfer preserved native identity and routed header to destination[\s\S]*?TryFixtureTabTransfer\(this, fixtureChild, transferredTab\) != TransferOutcome.Moved[\s\S]*?phase == 109[\s\S]*?Fixture return transfer restored both windows with the same loaded view/);
});


test('CEF development window shortcuts use the shared session and normal close path', () => {
    assert.match(cefNative, /case 'N': return 12;/);
    assert.match(cefNative, /flags == \(EVENTFLAG_CONTROL_DOWN \| EVENTFLAG_SHIFT_DOWN\) && key == 'W'\) return 13;/);
    assert.match(cefNative, /static_assert\(ShortcutCommand\('W', EVENTFLAG_CONTROL_DOWN\) == 3\);/);
    assert.match(cefNative, /static_assert\(ShortcutCommand\('N', EVENTFLAG_CONTROL_DOWN \| EVENTFLAG_ALTGR_DOWN\) == 0\);/);
    assert.match(cefView, /Fullscreen = 11,\s*NewWindow = 12, CloseWindow = 13/);
    assert.match(cefTabbed, /private bool CanUseWindowShortcut => !session.IsFixture && !shuttingDown && !windowClosed;/);
    assert.match(cefTabbed, /newWindow.Click \+= \(_, _\) => OpenWindowFromUser\(\);/);
    assert.match(cefTabbed, /private void OpenWindowFromUser\(\)\s*\{\s*if \(!CanUseWindowShortcut\) return;\s*if \(session.OpenWindow\(this\) is null\)\s*status.Text = "Development window or view limit reached.";/);
    assert.match(cefTabbed, /private void CloseWindowFromUser\(\)\s*\{\s*if \(!CanUseWindowShortcut\) return;[\s\S]*?window.Close\(\);\s*\}/);
    assert.match(cefTabbed, /if \(command is CefDevelopmentShortcut.NewWindow or CefDevelopmentShortcut.CloseWindow &&\s*!CanUseWindowShortcut\) return false;/);
    assert.match(cefTabbed, /case CefDevelopmentShortcut.NewWindow: HandleNavigationShortcut\(Key.N, ModifierKeys.Control\); break;\s*case CefDevelopmentShortcut.CloseWindow: HandleNavigationShortcut\(Key.W, ModifierKeys.Control \| ModifierKeys.Shift\); break;/);
    assert.match(cefTabbed, /case Key.N:\s*if \(!CanUseWindowShortcut\) return false;\s*OpenWindowFromUser\(\);\s*return true;/);
    assert.match(cefTabbed, /if \(modifiers == \(ModifierKeys.Control \| ModifierKeys.Shift\) && key == Key.W\)\s*\{\s*if \(!CanUseWindowShortcut\) return false;\s*CloseWindowFromUser\(\);\s*return true;/);
    assert.match(cefTabbed, /bool canAddView = !shuttingDown && session\.CanAddView;\s*add\.IsEnabled = canAddView;\s*newWindow\.IsEnabled = CanUseWindowShortcut && session\.HasWindowSlot && canAddView;/);
    assert.match(cefTabbed, /fixtureChild.HandleNavigationShortcut\(Key.N, ModifierKeys.Control\)[\s\S]*?fixtureChild.HandleNavigationShortcut\(Key.W, ModifierKeys.Control \| ModifierKeys.Shift\)[\s\S]*?Interactive window shortcuts refused in both fixture windows/);
});


test('CEF host internal pages are exact local chrome routes, never CEF URLs', () => {
    assert.match(cefTabbed, /private static string\? InternalTitle\(string url\) => url switch\s*\{\s*"veil:\/\/settings" => "Settings",[\s\S]*?"veil:\/\/about" => "About VEIL",\s*_ => null\s*\};/);
    assert.match(cefTabbed, /private bool CanShowInternalPage\(Tab tab\) =>[\s\S]*?tab.PendingNavigationId == 0 && !pageExitPending && !findInFlight[\s\S]*?tab.View.IsPageFullScreen == false;/);
    assert.match(cefTabbed, /request.Cancel = !AcceptTabEvent\(tab\) \|\| tab.InternalPage is not null;/);
    assert.match(cefTabbed, /private bool TryShowInternalPage\(Tab tab, string url\)[\s\S]*?InternalTitle\(url\) is null \|\| !CanShowInternalPage\(tab\)[\s\S]*?ApplyInternalPage\(tab, url\);[\s\S]*?private void ApplyInternalPage\(Tab tab, string\? url\)[\s\S]*?tab.InternalPage = url;[\s\S]*?Select\(tab\);/);
    assert.match(cefTabbed, /private void ReturnFromInternalPage\(Tab tab\)[\s\S]*?ClearInternalTrail\(tab\);\s*ApplyInternalPage\(tab, null\);/);
    assert.match(cefTabbed, /private void RenderInternalPage\(Tab tab\)[\s\S]*?internalBody.Children.Clear\(\);[\s\S]*?AcceptTabEvent\(tab\) \|\| !ReferenceEquals\(active, tab\)[\s\S]*?internalPanel.Visibility = Visibility.Visible;/);
    assert.match(cefTabbed, /if \(tab.InternalPage is not \{ \} previous\)[\s\S]*?WithActive\(view => view.Navigate\(requested\)\);[\s\S]*?tab.InternalPage = null;\s*tab.View.Navigate\(requested\);[\s\S]*?catch \(Exception error\)[\s\S]*?tab.InternalPage = previous;\s*Select\(tab\);/);
    assert.match(cefTabbed, /bool nativeLive = live && active!.InternalPage is null;[\s\S]*?bool canShowInternal = active is \{ \} settingsTab && CanShowInternalPage\(settingsTab\);\s*reload.IsEnabled = !shuttingDown && \(nativeLive \|\| canShowInternal\);/);
    assert.match(cefTabbed, /if \(active is \{ Closing: false, InternalPage: null \} current\)\s*\{\s*var source = current.View.Source;/);
    assert.match(cefTabbed, /if \(tab\.View\.DocumentTitle is \{ Length: > 0 \} title && !Equals\(tab\.Header\.Content, title\)\)\s*\{\s*tab\.Header\.Content = title;\s*UpdateTabAccessibility\(tab, ReferenceEquals\(active, tab\)\);/);
    assert.match(cefTabbed, /item.PendingNavigationId == 0 && item.InternalPage is null &&/);
    assert.match(cefTabbed, /Host internal pages isolated per tab and returned without replacing native view/);
});


test('CEF development settings categories are host-only read-only pages with render-bound controls', () => {
    assert.match(cefTabbed, /private static readonly string\[\] InternalRoutes =\s*\[\s*"veil:\/\/settings", "veil:\/\/settings\/security", "veil:\/\/settings\/network",\s*"veil:\/\/settings\/search", "veil:\/\/settings\/site-data", "veil:\/\/bookmarks", "veil:\/\/history",\s*"veil:\/\/downloads", "veil:\/\/settings\/permissions", "veil:\/\/about"\s*\];/);
    assert.match(cefTabbed, /private static \(string Label, string Value\)\[\] InternalRows\(string url\) => url switch[\s\S]*?\("Protected profile", "Not connected"\)[\s\S]*?\("Navigation", "Local HTTP test URLs only"\)[\s\S]*?\("Search provider", "Not connected; no external search requests"\)[\s\S]*?\("Site-data operations", "Restricted to authorized synthetic fixtures"\)[\s\S]*?\("Permission exceptions", "Not connected; no changes permitted here"\)[\s\S]*?_ => \[\]/);
    assert.match(cefTabbed, /private bool IsCurrentInternalRender\(Tab tab, string url, object epoch\) =>\s*ReferenceEquals\(internalRenderEpoch, epoch\) && AcceptTabEvent\(tab\) &&\s*ReferenceEquals\(active, tab\) && tab.InternalPage == url &&\s*internalPanel.Visibility == Visibility.Visible;/);
    assert.match(cefTabbed, /var epoch = internalRenderEpoch = new\(\);\s*internalBody.Children.Clear\(\);/);
    assert.match(cefTabbed, /foreach \(string route in InternalRoutes\)[\s\S]*?IsEnabled = route != url[\s\S]*?if \(IsCurrentInternalRender\(tab, url, epoch\)\) TryShowInternalPage\(tab, route\);/);
    assert.match(cefTabbed, /if \(IsCurrentInternalRender\(tab, url, epoch\)\) ReturnFromInternalPage\(tab\);/);
    const render = cefTabbed.slice(cefTabbed.indexOf('private static (string Label, string Value)[] InternalRows'), cefTabbed.indexOf('private void NavigateAddress()'));
    assert.doesNotMatch(render, /CefNative\.|\.Navigate\(|ShowInternalHtml\(|File\.|Directory\.|new CheckBox|new TextBox|new ComboBox/);
    assert.match(cefTabbed, /staleLink.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);\s*if \(second.InternalPage != route\)[\s\S]*?Settings categories used exact read-only routes and refused stale controls/);
});


test('CEF local navigation history stays bounded and separate from native history', () => {
    assert.match(cefTabbed, /private const int InternalTrailLimit = 32;/);
    assert.match(cefTabbed, /internal readonly List<string> InternalTrail = new\(\);\s*internal int InternalIndex = -1;/);
    assert.match(cefTabbed, /private static bool HasCurrentInternalAnchor\(Tab tab\) =>\s*tab.InternalTrail.Count != 0 &&\s*tab.InternalAnchorSource == tab.View.Source &&\s*tab.InternalAnchorNavigation == tab.LastNavigationId;/);
    assert.match(cefTabbed, /if \(tab.InternalPage == url\) return true;[\s\S]*?int next = tab.InternalIndex \+ 1;\s*if \(next < tab.InternalTrail.Count\)\s*tab.InternalTrail.RemoveRange\(next, tab.InternalTrail.Count - next\);\s*tab.InternalTrail.Add\(url\);\s*if \(tab.InternalTrail.Count > InternalTrailLimit\) tab.InternalTrail.RemoveAt\(0\);/);
    assert.match(cefTabbed, /if \(!request.IsRedirected\) ClearInternalTrail\(tab\);\s*tab.PendingNavigationId = request.NavigationId;/);
    assert.match(cefTabbed, /private bool CanStepInternal\(Tab tab, int direction\)[\s\S]*?direction == 1 && tab.InternalIndex == -1 && HasCurrentInternalAnchor\(tab\);/);
    assert.match(cefTabbed, /private void StepActiveHistory\(int direction\)[\s\S]*?if \(CanStepInternal\(tab, direction\)\)[\s\S]*?ApplyInternalPage\(tab, tab.InternalIndex < 0 \? null : tab.InternalTrail\[tab.InternalIndex\]\);\s*return;[\s\S]*?if \(tab.InternalPage is not null\) return;[\s\S]*?WithActive\(view => view.GoBack\(\)\);[\s\S]*?WithActive\(view => view.GoForward\(\)\);/);
    assert.match(cefTabbed, /private void ReloadActivePage\(\)[\s\S]*?if \(tab.InternalPage is \{ \} url\)[\s\S]*?ApplyInternalPage\(tab, url\);\s*return;[\s\S]*?WithActive\(view => view.Reload\(\)\);/);
    assert.match(cefTabbed, /back.Click \+= \(_, _\) => StepActiveHistory\(-1\);\s*forward.Click \+= \(_, _\) => StepActiveHistory\(1\);\s*reload.Click \+= \(_, _\) => ReloadActivePage\(\);/);
    assert.match(cefTabbed, /if \(key == Key.Left && back.IsEnabled\) StepActiveHistory\(-1\);\s*if \(key == Key.Right && forward.IsEnabled\) StepActiveHistory\(1\);/);
    assert.match(cefTabbed, /for \(int i = 0; i < historyCount; i\+\+\) StepActiveHistory\(-1\);[\s\S]*?second.InternalIndex != -1[\s\S]*?first.InternalTrail.Count != 0[\s\S]*?StepActiveHistory\(1\);[\s\S]*?second.InternalTrail.Count != 2[\s\S]*?Internal history stepped through local routes and preserved native anchor without replay/);
});


test('CEF fixture library pages share bounded in-memory collections and reject stale actions', () => {
    assert.match(cefTabbed, /private bool CanUseFixtureLibrary\(Tab tab, string url, object epoch\) =>\s*fixture is not null && engine.IsReady && IsLibraryRoute\(url\) &&\s*IsCurrentInternalRender\(tab, url, epoch\) && CanShowInternalPage\(tab\);/);
    assert.match(cefTabbed, /private void RenderFixtureLibrary\(StackPanel details, Tab tab, string url, object epoch\)[\s\S]*?if \(fixture is null \|\| !engine.IsReady\)[\s\S]*?return;[\s\S]*?RenderFixtureEntries\(details, bookmarks, bookmarkList,[\s\S]*?RenderFixtureEntries\(details, visits, visitList,/);
    assert.match(cefTabbed, /if \(!Authorized\(\) \|\| visits.Count == 0 \|\|\s*!CommitFixtureEdit\(visits, Authorized, visits.Clear, \(\) => visits.Count == 0\)\) return;/);
    assert.match(cefTabbed, /open.Click \+= \(_, _\) =>\s*\{\s*if \(!authorized\(\) \|\| !entries.Any\(item => ReferenceEquals\(item, entry\)\) \|\|\s*!IsFixtureBookmarkUrl\(target\)\) return;\s*address.Text = target;\s*NavigateAddress\(\);/);
    assert.match(cefTabbed, /remove.Click \+= \(_, _\) =>\s*\{\s*if \(!authorized\(\) \|\| !entries.Any\(item => ReferenceEquals\(item, entry\)\) \|\|\s*!CommitFixtureEdit\(entries, authorized, \(\) => entries.Remove\(entry\),\s*\(\) => !entries.Any\(item => ReferenceEquals\(item, entry\)\)\)\) return;\s*mirror.Items.Remove\(entry\);[\s\S]*?RefreshVisibleLibrary\(\);/);
    assert.match(cefTabbed, /private void RefreshVisibleLibrary\(\)[\s\S]*?IsLibraryRoute\(url\) && AcceptTabEvent\(tab\)\)\s*RenderInternalPage\(tab\);/);
    assert.match(cefTabbed, /if \(IsLibraryRoute\(url\)\) RenderFixtureLibrary\(details, tab, url, epoch\);/);
    assert.match(cefTabbed, /removeBookmark.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);\s*staleOpen.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);\s*staleRemove.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?Fixture bookmark page removed exact entry and refused stale open and remove controls/);
    assert.match(cefTabbed, /removeVisit.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?clearHistory.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?Fixture history page removed exact visit and cleared the shared fixture list/);
    const library = cefTabbed.slice(cefTabbed.indexOf('private static bool IsLibraryRoute'), cefTabbed.indexOf('// Native OnLoadEnd reports HTTP status'));
    assert.doesNotMatch(library, /CefNative\.|\.Navigate\(|ShowInternalHtml\(|File\.|Directory\./);
});


test('CEF appearance preferences are session-only and apply to current and future windows', () => {
    assert.match(cefTabbed, /private sealed record ChromePreferences\(bool CompactTabs = false, bool ShowZoomControls = true\);/);
    assert.match(cefTabbed, /internal ChromePreferences Preferences \{ get; private set; \} = new\(\);/);
    assert.match(cefTabbed, /internal bool TrySetChromePreferences\(TabbedDevelopmentHost source, Tab tab, object epoch,\s*ChromePreferences requested\)[\s\S]*?app.Dispatcher.VerifyAccess\(\);[\s\S]*?!source.IsCurrentInternalRender\(tab, "veil:\/\/settings", epoch\)[\s\S]*?!source.CanShowInternalPage\(tab\)\) return false;[\s\S]*?Preferences = requested;[\s\S]*?if \(host.shuttingDown \|\| host.windowClosed\) continue;\s*host.ApplyChromePreferences\(\);[\s\S]*?host.RenderInternalPage\(selected\);/);
    assert.match(cefTabbed, /window.Closed \+= \(_, _\) => windowClosed = true;\s*ApplyChromePreferences\(\);/);
    assert.match(cefTabbed, /var header = new Button \{ Content = "New tab" \};\s*ApplyTabWidth\(header\);/);
    assert.match(cefTabbed, /private void ApplyTabWidth\(Button header\)[\s\S]*?header.MinWidth = 72;\s*header.MaxWidth = 160;[\s\S]*?header.MaxWidth = 240;\s*header.MinWidth = 95;/);
    assert.match(cefTabbed, /private void ApplyChromePreferences\(\)\s*\{\s*foreach \(var tab in tabs\) ApplyTabWidth\(tab.Header\);[\s\S]*?zoomOut.Visibility = zoomIn.Visibility = zoomLabel.Visibility = zoomReset.Visibility = visibility;/);
    assert.match(cefTabbed, /button.Click \+= \(_, _\) => session.TrySetChromePreferences\(this, tab, epoch, next\);/);
    assert.match(cefTabbed, /if \(url == "veil:\/\/settings"\) RenderChromePreferences\(details, tab, epoch\);/);
    assert.match(cefTabbed, /compactButton.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);\s*staleZoom.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?childTab.Header.MaxWidth != 160[\s\S]*?fixtureChild.zoomReset.Visibility != Visibility.Collapsed[\s\S]*?resetButton.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?Session appearance updated both windows and refused stale controls then reset defaults/);
    const appearance = cefTabbed.slice(cefTabbed.indexOf('private void ApplyTabWidth('), cefTabbed.indexOf('private static bool IsLibraryRoute'));
    assert.doesNotMatch(appearance, /CefNative\.|\.Navigate\(|File\.|Directory\.|NetworkSettings|ShowInternalHtml/);
});


test('CEF downloads page displays live denial callback counts without enabling transfers', () => {
    assert.match(cefTabbed, /"veil:\/\/downloads" => "Downloads",/);
    assert.match(cefTabbed, /private sealed record DownloadDenials\(int TabNumber, bool Selected, uint Total, uint Blob\);/);
    assert.match(cefTabbed, /private DownloadDenials\[\] ReadDownloadDenials\(\)\s*\{\s*if \(shuttingDown \|\| windowClosed \|\| !engine.IsReady\) return \[\];[\s\S]*?if \(!AcceptTabEvent\(tab\)\) continue;\s*ulong id = tab.View.NativeHandle;\s*if \(id == 0 \|\| CefNative.VeilCefClosed\(id\) != 0\) continue;\s*uint total = CefNative.VeilCefDownloadsBlocked\(id\);\s*uint blob = CefNative.VeilCefBlobDownloadsBlocked\(id\);/);
    assert.match(cefTabbed, /rows.Add\(new DownloadDenials\(i \+ 1, ReferenceEquals\(active, tab\), total, blob\)\);/);
    assert.match(cefTabbed, /if \(IsCurrentInternalRender\(tab, "veil:\/\/downloads", epoch\) && CanShowInternalPage\(tab\)\)\s*RenderInternalPage\(tab\);/);
    assert.match(cefTabbed, /if \(url == "veil:\/\/downloads"\) RenderDownloadDenials\(details, tab, epoch\);/);
    assert.match(cefTabbed, /downloadsOpen.Click \+= \(_, _\) =>\s*\{\s*if \(active is \{ \} tab\) TryShowInternalPage\(tab, "veil:\/\/downloads"\);/);
    assert.match(cefTabbed, /refreshDownloads.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);\s*var refreshedEpoch = internalRenderEpoch;\s*refreshDownloads.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?Download diagnostics read current-window denial counters and refused stale refresh/);
    const downloads = cefTabbed.slice(cefTabbed.indexOf('private sealed record DownloadDenials'), cefTabbed.indexOf('// Permission prompt callbacks and media access callbacks'));
    assert.doesNotMatch(downloads, /File\.|Directory\.|\.Navigate\(|\.Source|DocumentTitle|VeilCef(?:Start|Cancel|Click|Write)|ShowInternalHtml/);
});


test('CEF tabbed host numeric WPF Thickness literals use supported constructor arity', () => {
    const margins = [...cefTabbed.matchAll(/\bnew Thickness\(\s*([-\d.,\s]+)\)/g)];
    assert.ok(margins.length > 0, 'expected numeric Thickness constructions');
    for (const match of margins) {
        assert.ok([1, 4].includes(match[1].split(',').length), 'invalid WPF Thickness constructor: ' + match[0]);
    }
});


test('CEF network diagnostics distinguish native completion domains and retain only tab-local status', () => {
    assert.match(cefTabbed, /internal NavigationDiagnostic\? NetworkDiagnostic;/);
    assert.match(cefTabbed, /tab.NetworkDiagnostic = new NavigationDiagnostic\("Loading", "Waiting for the current local HTTP navigation.", false\);/);
    assert.match(cefTabbed, /tab.PendingNavigationId != completed.NavigationId\) return;\s*tab.PendingNavigationId = 0;\s*tab.NetworkDiagnostic = DescribeNavigation\(completed\);/);
    assert.match(cefTabbed, /private static NavigationDiagnostic DescribeNavigation\(EngineNavigationCompletedEventArgs completed\)[\s\S]*?if \(completed.IsCanceled\)[\s\S]*?completed.NativeResult.Domain != EngineErrorDomain.Cef[\s\S]*?int code = completed.NativeErrorCode;[\s\S]*?if \(completed.IsSuccess\)[\s\S]*?>= 400 and <= 599[\s\S]*?-102 => "CEF connection refused."/);
    assert.match(cefTabbed, /tab.NetworkDiagnostic = new NavigationDiagnostic\("Process failure",\s*"A browser child process failed. This is not a network diagnosis.", true\);/);
    assert.match(cefTabbed, /var diagnostic = nativeLive && !shuttingDown \? active!.NetworkDiagnostic : null;\s*networkNotice.Text = diagnostic is \{ ShowNotice: true \} \? diagnostic.Detail : "";/);
    assert.match(cefTabbed, /if \(IsCurrentInternalRender\(tab, "veil:\/\/settings\/network", epoch\) && CanShowInternalPage\(tab\)\)\s*RenderInternalPage\(tab\);/);
    assert.match(cefTabbed, /if \(url == "veil:\/\/settings\/network"\) RenderNetworkDiagnostic\(details, tab, epoch\);/);
    assert.match(cefTabbed, /!failed.Detail.StartsWith\("HTTP 404:", StringComparison.Ordinal\)[\s\S]*?OnTabNavigationCompleted\(first, new EngineNavigationCompletedEventArgs\(first.LastNavigationId,[\s\S]*?!ReferenceEquals\(first.NetworkDiagnostic, failed\)[\s\S]*?Network diagnostics distinguished HTTP failure, cancellation and foreign codes without stale publication/);
    const networkDiagnostic = cefTabbed.slice(cefTabbed.indexOf('// Native OnLoadEnd reports HTTP status'), cefTabbed.indexOf('// Read denial callbacks, not unique downloads.'));
    assert.doesNotMatch(networkDiagnostic, /CefNative\.|\.Navigate\(|\.Reload\(|\.Source|DocumentTitle|File\.|Directory\.|NetworkSettings|\.Name\b/);
});


test('CEF permission diagnostics only observe denial callbacks for current owned live tabs', () => {
    assert.match(cefTabbed, /private sealed record PermissionDenials\(int TabNumber, bool Selected, uint Prompts, uint Media\);/);
    assert.match(cefTabbed, /private PermissionDenials\[\] ReadPermissionDenials\(\)\s*\{\s*if \(shuttingDown \|\| windowClosed \|\| !engine.IsReady\) return \[\];[\s\S]*?if \(!AcceptTabEvent\(tab\)\) continue;\s*ulong id = tab.View.NativeHandle;\s*if \(id == 0 \|\| CefNative.VeilCefClosed\(id\) != 0\) continue;\s*uint prompts = CefNative.VeilCefPermissionsDenied\(id\);\s*uint media = CefNative.VeilCefMediaPermissionsDenied\(id\);/);
    assert.match(cefTabbed, /rows.Add\(new PermissionDenials\(i \+ 1, ReferenceEquals\(active, tab\), prompts, media\)\);/);
    assert.match(cefTabbed, /if \(IsCurrentInternalRender\(tab, "veil:\/\/settings\/permissions", epoch\) && CanShowInternalPage\(tab\)\)\s*RenderInternalPage\(tab\);/);
    assert.match(cefTabbed, /if \(url == "veil:\/\/settings\/permissions"\) RenderPermissionDenials\(details, tab, epoch\);/);
    assert.match(cefTabbed, /refreshPermissions.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);\s*var permissionEpoch = internalRenderEpoch;\s*refreshPermissions.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?Permission diagnostics read both live tabs and rejected stale refresh controls/);
    assert.match(cefTabbed, /var rootPermissions = ReadPermissionDenials\(\);\s*var childPermissions = fixtureChild.ReadPermissionDenials\(\);[\s\S]*?Permission diagnostics excluded closed tabs and other windows/);
    const permissions = cefTabbed.slice(cefTabbed.indexOf('private sealed record PermissionDenials'), cefTabbed.indexOf('// Read-only synthetic metadata;'));
    assert.doesNotMatch(permissions, /File\.|Directory\.|\.Navigate\(|\.Source|DocumentTitle|VeilCef(?:Start|Cancel|Click|Write|Set|Grant)|ShowInternalHtml/);
});


test('CEF site data internal page reads only fixture metadata and rejects stale async publication', () => {
    assert.match(cefTabbed, /private bool CanReadFixtureSiteData\(Tab tab\) =>\s*fixture is not null && engine.IsReady && CanShowInternalPage\(tab\) &&\s*tab.View.SiteDataSupport == SiteDataCapabilities.CefTabFixture &&\s*IsFixtureBookmarkUrl\(tab.View.Source\);/);
    assert.match(cefTabbed, /private bool CanPublishSiteData\(Tab tab, object epoch, ulong id, ulong navigation, string source\) =>\s*IsCurrentInternalRender\(tab, "veil:\/\/settings\/site-data", epoch\) &&\s*CanReadFixtureSiteData\(tab\) && tab.View.NativeHandle == id &&\s*tab.LastNavigationId == navigation && tab.View.Source == source;/);
    assert.match(cefTabbed, /if \(siteDataReadInFlight \|\| siteDataMutationInFlight \|\| !IsCurrentInternalRender\(tab, "veil:\/\/settings\/site-data", epoch\) \|\|\s*!CanReadFixtureSiteData\(tab\)\) return;/);
    assert.match(cefTabbed, /var domains = await reader.GetCookieDomainsAsync\(\);\s*if \(!Current\(\)\) return;[\s\S]*?domains.Any\(domain => domain is not \("127.0.0.1" or "localhost"\)\)[\s\S]*?double\? usage = await reader.GetOriginStorageUsageAsync\(origin\);\s*if \(!Current\(\)\) return;[\s\S]*?output.Tag = snapshot;/);
    assert.match(cefTabbed, /finally\s*\{\s*siteDataReadInFlight = false;\s*if \(Current\(\)\) scan.IsEnabled = true;/);
    assert.match(cefTabbed, /if \(url == "veil:\/\/settings\/site-data"\) RenderFixtureSiteData\(details, tab, epoch\);/);
    assert.match(cefTabbed, /!siteDataReadInFlight && !siteDataMutationInFlight &&\s*tabs.All/);
    assert.match(cefTabbed, /Site data page read synthetic cookie domains and current origin usage[\s\S]*?fixtureStaleSiteDataTag = output.Tag;\s*Select\(first!\);[\s\S]*?ReferenceEquals\(fixtureStaleSiteDataResult.Tag, fixtureStaleSiteDataTag\)[\s\S]*?Site data observation refused stale publication after tab switch/);
    const siteData = cefTabbed.slice(cefTabbed.indexOf('// Read-only synthetic metadata;'), cefTabbed.indexOf('// Exact domain deletion only.'));
    assert.doesNotMatch(siteData, /IEngineSiteDataWriter|DeleteCookieDomainAsync|ClearOriginStorageAsync|ClearProfileDataAsync|CefNative\.|File\.|Directory\.|\.Navigate\(|ShowInternalHtml/);
});


test('CEF fixture cookie mutation requires current observed exact domain and one-shot confirmation', () => {
    assert.match(cefTabbed, /bool CurrentSnapshot\(\) => !siteDataReadInFlight && !siteDataMutationInFlight &&\s*ReferenceEquals\(output.Tag, snapshot\) && CanPublishSiteData\(tab, epoch, id, navigation, source\);/);
    assert.match(cefTabbed, /if \(!CurrentSnapshot\(\) \|\| domain is not \("127.0.0.1" or "localhost"\)\) return;\s*var token = confirmationToken = new object\(\);/);
    assert.match(cefTabbed, /cancel.Click \+= \(_, _\) =>\s*\{\s*if \(!CurrentSnapshot\(\) \|\| !ReferenceEquals\(confirmationToken, token\)\) return;\s*confirmationToken = null;\s*confirmation.Children.Clear\(\);/);
    assert.match(cefTabbed, /confirm.Click \+= \(_, _\) =>\s*\{\s*if \(!CurrentSnapshot\(\) \|\| !ReferenceEquals\(confirmationToken, token\)\) return;\s*confirmationToken = null;\s*siteDataMutationTask = DeleteFixtureCookieDomainAsync/);
    assert.match(cefTabbed, /bool Current\(\) => CanPublishSiteData\(tab, epoch, id, navigation, source\);\s*if \(siteDataReadInFlight \|\| siteDataMutationInFlight \|\| !Current\(\) \|\|\s*!ReferenceEquals\(output.Tag, snapshot\) \|\| domain is not \("127.0.0.1" or "localhost"\) \|\|\s*!snapshot.Domains.Contains\(domain, StringComparer.Ordinal\)\) return null;/);
    assert.match(cefTabbed, /siteDataMutationInFlight = true;\s*scan.IsEnabled = false;[\s\S]*?output.Tag = null;\s*actions.Children.Clear\(\);[\s\S]*?await \(\(IEngineSiteDataWriter\)tab.View\).DeleteCookieDomainAsync\(domain, Current\);/);
    assert.match(cefTabbed, /finally\s*\{\s*siteDataMutationInFlight = false;\s*if \(Current\(\)\) scan.IsEnabled = true;/);
    assert.match(cefTabbed, /cancel.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);\s*staleConfirm.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?Cookie domain page required confirmation and rejected canceled and duplicate actions/);
    const cookieMutation = cefTabbed.slice(cefTabbed.indexOf('// Exact domain deletion only.'), cefTabbed.indexOf('// Exact preserved-origin storage clear.'));
    assert.doesNotMatch(cookieMutation, /ClearOriginStorageAsync|ClearProfileDataAsync|CefNative\.|File\.|Directory\.|\.Navigate\(|ShowInternalHtml/);
});


test('CEF fixture origin storage mutation is bound to observed current origin and shared one-shot confirmation', () => {
    assert.match(cefTabbed, /if \(snapshot.UsageBytes is double usage && double.IsFinite\(usage\) && usage >= 0\)[\s\S]*?string origin = new Uri\(source\).GetLeftPart\(UriPartial.Authority\);[\s\S]*?Tag = "clear-origin-storage"/);
    assert.match(cefTabbed, /clear.Click \+= \(_, _\) =>\s*\{\s*if \(!CurrentSnapshot\(\)\) return;\s*var token = confirmationToken = new object\(\);/);
    assert.match(cefTabbed, /cancelStorage.Click \+= \(_, _\) =>\s*\{\s*if \(!CurrentSnapshot\(\) \|\| !ReferenceEquals\(confirmationToken, token\)\) return;\s*confirmationToken = null;\s*confirmation.Children.Clear\(\);/);
    assert.match(cefTabbed, /confirmStorage.Click \+= \(_, _\) =>\s*\{\s*if \(!CurrentSnapshot\(\) \|\| !ReferenceEquals\(confirmationToken, token\)\) return;\s*confirmationToken = null;\s*originStorageMutationTask = ClearFixtureOriginStorageAsync/);
    assert.match(cefTabbed, /private async Task<bool> ClearFixtureOriginStorageAsync[\s\S]*?bool Current\(\) => CanPublishSiteData\(tab, epoch, id, navigation, source\);\s*if \(siteDataReadInFlight \|\| siteDataMutationInFlight \|\| !Current\(\) \|\|[\s\S]*?!ReferenceEquals\(output.Tag, snapshot\)[\s\S]*?!IsFixtureBookmarkUrl\(source\)\) return false;\s*string origin = new Uri\(source\).GetLeftPart\(UriPartial.Authority\);/);
    assert.match(cefTabbed, /siteDataMutationInFlight = true;\s*scan.IsEnabled = false;\s*output.Tag = null;\s*actions.Children.Clear\(\);[\s\S]*?await \(\(IEngineSiteDataWriter\)tab.View\).ClearOriginStorageAsync\(origin, Current\);/);
    assert.match(cefTabbed, /cancel.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);\s*stale.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?Origin storage page required confirmation and rejected canceled and duplicate actions/);
    const originMutation = cefTabbed.slice(cefTabbed.indexOf('// Exact preserved-origin storage clear.'), cefTabbed.indexOf('// Static descriptions of implemented development boundaries'));
    assert.doesNotMatch(originMutation, /DeleteCookieDomainAsync|ClearProfileDataAsync|CefNative\.|File\.|Directory\.|\.Navigate\(|ShowInternalHtml/);
});


test('CEF idle title refresh is event-dirtied with a bounded fallback and unchanged pump lifetime', () => {
    assert.match(cefTabbed, /internal bool TitleRefreshPending = true;\s*internal long NextTitleRefresh;/);
    assert.match(cefTabbed, /view.TitleChanged \+= \(_, _\) =>\s*\{\s*if \(CurrentTabOwner\(tab\) is not null\) tab.TitleRefreshPending = true;/);
    assert.match(cefTabbed, /TitleRefreshInterval = Math.Max\(1L, System.Diagnostics.Stopwatch.Frequency \/ 4\);/);
    assert.match(cefTabbed, /private bool RefreshTabTitle\(Tab tab, long now\)\s*\{\s*if \(!AcceptTabEvent\(tab\) \|\| tab.InternalPage is not null \|\| tab.View.NativeHandle == 0 \|\|\s*\(!tab.TitleRefreshPending && now < tab.NextTitleRefresh\)\) return false;\s*tab.TitleRefreshPending = false;\s*tab.NextTitleRefresh = now \+ TitleRefreshInterval;/);
    assert.match(cefTabbed, /tab.InternalPage = url;\s*tab.TitleRefreshPending = true;\s*tab.Header.Content/);
    assert.match(cefTabbed, /tab.Header.Content = "New tab";\s*tab.TitleRefreshPending = true;\s*Select\(tab\);/);
    assert.match(cefTabbed, /private void Tick\(\)\s*\{\s*long now = System.Diagnostics.Stopwatch.GetTimestamp\(\);[\s\S]*?tickTabs.AddRange\(tabs\);\s*try\s*\{\s*foreach \(var tab in tickTabs\)[\s\S]*?CefNative.VeilCefReadyToClose\(tab.ClosingId\)[\s\S]*?RefreshTabTitle\(tab, now\);\s*\}\s*\}\s*finally \{ tickTabs.Clear\(\); \}\s*retired.RemoveAll[\s\S]*?RefreshToolbar\(\);\s*if \(fixture is not null && !shuttingDown\) RunFixture\(\);/);
    assert.match(cefTabbed, /RefreshTabTitle\(first, titleNow \+ TitleRefreshInterval - 1\)[\s\S]*?Idle title refresh skipped unchanged intervals and retained dirty and fallback reads/);
    assert.match(cefTabbed, /second.TitleRefreshPending = true;\s*if \(RefreshTabTitle\(second, titleNow\) \|\| !second.TitleRefreshPending[\s\S]*?Internal route title protected from native title refresh/);
    const titleRefresh = cefTabbed.slice(cefTabbed.indexOf('private bool RefreshTabTitle('), cefTabbed.lastIndexOf('private void Tick()'));
    assert.doesNotMatch(titleRefresh, /VeilCefPump|Dispose\(|\.Navigate\(|\.Reload\(|File\.|Directory\.|Thread\.Sleep|Task\.Delay/);
});


test('CEF toolbar refresh reuses only synchronous observations and skips unchanged label formatting', () => {
    assert.match(cefTabbed, /private bool CanStepInternal\(Tab tab, int direction\)\s*\{\s*if \(direction is not \(-1 or 1\) \|\| !CanShowInternalPage\(tab\)\) return false;\s*return CanStepObservedInternalHistory\(tab, direction\);/);
    assert.match(cefTabbed, /settingsOpen.IsEnabled = downloadsOpen.IsEnabled = canShowInternal;/);
    assert.match(cefTabbed, /canShowInternal && CanStepObservedInternalHistory\(historyTab, -1\)/);
    assert.match(cefTabbed, /canShowInternal && CanStepObservedInternalHistory\(forwardTab, 1\)/);
    assert.match(cefTabbed, /string source = live \? active!.View.Source : "";\s*bookmarkAdd.IsEnabled = live && bookmarks.Count < FixtureBookmarkLimit &&\s*bookmarks.All\(entry => entry.Url != source\);/);
    assert.match(cefTabbed, /private bool UpdateZoomPresentation\(double\? roundedPercent\)\s*\{\s*if \(displayedZoomPercent == roundedPercent\) return false;\s*displayedZoomPercent = roundedPercent;\s*zoomLabel.Text = roundedPercent is \{ \} percent \? \$"\{percent\}%" : "";/);
    assert.match(cefTabbed, /private bool UpdatePopupPresentation\(uint blocked\)\s*\{\s*if \(displayedPopupCount == blocked\) return false;\s*displayedPopupCount = blocked;\s*popupNotice.Text/);
    assert.match(cefTabbed, /uint blocked = nativeLive && !shuttingDown \? CefNative.VeilCefPopupsBlocked\(active!.View.NativeHandle\) : 0;\s*UpdatePopupPresentation\(blocked\);/);
    assert.match(cefTabbed, /UpdatePopupPresentation\(0\) \|\| popupNotice.Text != ""[\s\S]*?Toolbar presentation skipped unchanged formatting and restored live observations/);
    const toolbar = cefTabbed.slice(cefTabbed.indexOf('private void RefreshToolbar()'), cefTabbed.indexOf('private bool UpdateZoomPresentation('));
    assert.equal((toolbar.match(/CanShowInternalPage\(/g) ?? []).length, 1);
    const presentation = cefTabbed.slice(cefTabbed.indexOf('private bool UpdateZoomPresentation('), cefTabbed.indexOf('// The CEF pump and close checks still run every tick.'));
    assert.doesNotMatch(presentation, /CefNative\.|\.View\.|CanShowInternalPage|CanStepInternal|\.Navigate\(|\.Reload\(|File\.|Directory\./);
});


test('CEF tick snapshots reuse storage without retaining closed hosts or views', () => {
    assert.match(cefTabbed, /private readonly List<TabbedDevelopmentHost> tickHosts = new\(WindowLimit\);\s*private bool ticking;/);
    assert.match(cefTabbed, /if \(ticking\) return;\s*ticking = true;\s*try\s*\{\s*CefNative.VeilCefPump\(\);/);
    assert.match(cefTabbed, /finally\s*\{\s*\/\/ Clear references even after an early return or failure.\s*tickHosts.Clear\(\);\s*ticking = false;\s*\}/);
    assert.match(cefTabbed, /private readonly List<Tab> tickTabs = new\(\);/);
    assert.match(cefTabbed, /foreach \(var tab in tickTabs\)\s*\{\s*if \(!ReferenceEquals\(tab.Owner, this\)\) continue;/);
    assert.match(cefTabbed, /finally \{ tickTabs.Clear\(\); \}\s*retired.RemoveAll\(static id => CefNative.VeilCefClosed\(id\) != 0\);/);
    assert.match(cefView, /internal void ReapReleasedViews\(\)\s*\{\s*dispatcher.VerifyAccess\(\);[\s\S]*?views.RemoveAll\(static view => view.IsSlotReleased\);/);
    assert.match(cefTabbed, /Engine.ReapReleasedViews\(\);\s*if \(hosts.Count != 0 \|\| CefNative.VeilCefLiveViewCount\(\) != 0\) return;/);
    assert.match(cefTabbed, /if \(tickTabs.Count != 0 \|\| closedChild.tickTabs.Count != 0 \|\|\s*engine.TrackedViewCount != 1[\s\S]*?Released view reservations reaped and reusable tab snapshots cleared after window close/);
    const tabTick = cefTabbed.slice(cefTabbed.lastIndexOf('private void Tick()'), cefTabbed.indexOf('private void RunFixture()'));
    assert.doesNotMatch(tabTick, /tabs.ToArray\(\)|GC.Collect\(|Thread.Sleep/);
    const sessionTick = cefTabbed.slice(cefTabbed.indexOf('private void Tick()'), cefTabbed.indexOf('private sealed class Tab('));
    assert.doesNotMatch(sessionTick, /hosts.ToArray\(\)|GC.Collect\(|Thread.Sleep/);
});


test('CEF development chrome exposes distinct accessible names and current tab metadata', () => {
    assert.match(cefTabbed, /using System.Windows.Automation;/);
    assert.match(cefTabbed, /window.Content = layout;\s*ConfigureChromeAccessibility\(\);/);
    assert.match(cefTabbed, /Describe\(address, "Address bar", "Ctrl\+L"\);\s*Describe\(add, "New tab", "Ctrl\+T"\);/);
    assert.match(cefTabbed, /Describe\(zoomOut, "Zoom out"\);\s*Describe\(zoomIn, "Zoom in"\);\s*Describe\(zoomReset, "Reset zoom to 100 percent"\);/);
    assert.match(cefTabbed, /private static void UpdateTabAccessibility\(Tab tab, bool selected\)[\s\S]*?AutomationProperties.SetName\(tab.Header, title\);[\s\S]*?tab.Closing \? "Closing" : selected \? "Selected tab" : "Background tab";[\s\S]*?AutomationProperties.SetItemStatus\(tab.Header, state\);/);
    assert.match(cefTabbed, /item.Header.FontWeight = ReferenceEquals\(item, active\) \? FontWeights.Bold : FontWeights.Normal;\s*UpdateTabAccessibility\(item, ReferenceEquals\(item, active\)\);/);
    assert.match(cefTabbed, /tab.Header.IsEnabled = false;\s*UpdateTabAccessibility\(tab, ReferenceEquals\(active, tab\)\);\s*CefNative.VeilCefCancelOwnedAttachment/);
    assert.match(cefTabbed, /tab.Header.Content = title;\s*UpdateTabAccessibility\(tab, ReferenceEquals\(active, tab\)\);/);
    assert.match(cefTabbed, /AutomationProperties.SetHeadingLevel\(heading, AutomationHeadingLevel.Level1\);/);
    assert.match(cefTabbed, /AutomationProperties.SetItemStatus\(link, route == url \? "Current page" : "Other page"\);/);
    assert.match(cefTabbed, /Host controls exposed distinct accessible names and selected tab metadata/);
    assert.match(cefTabbed, /Internal page exposed accessible title and heading metadata/);
    const accessibility = cefTabbed.slice(cefTabbed.indexOf('private void ConfigureChromeAccessibility()'), cefTabbed.indexOf('private Tab? AddTab()'));
    assert.doesNotMatch(accessibility, /CefNative\.|\.View\.|\.Navigate\(|\.Reload\(|\.Click\s*\+=|File\.|Directory\./);
});


test('CEF scrollable tab layout and header keyboard navigation preserve host command boundaries', () => {
    assert.match(cefTabbed, /private readonly ScrollViewer tabViewport = new\(\)[\s\S]*?HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,[\s\S]*?VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,[\s\S]*?CanContentScroll = false, Focusable = false/);
    assert.match(cefTabbed, /tabViewport.Content = strip;\s*DockPanel.SetDock\(tabViewport, Dock.Top\);\s*layout.Children.Add\(tabViewport\);/);
    assert.match(cefTabbed, /private readonly WrapPanel toolbar = new\(\)[\s\S]*?private readonly DockPanel addressRow = new\(\)/);
    assert.match(cefTabbed, /DockPanel.SetDock\(addressRow, Dock.Top\);\s*DockPanel.SetDock\(go, Dock.Right\);\s*addressRow.Children.Add\(go\);\s*addressRow.Children.Add\(address\);\s*layout.Children.Add\(addressRow\);/);
    assert.match(cefTabbed, /tab.Header.PreviewKeyDown \+= \(_, e\) =>\s*\{\s*if \(Keyboard.Modifiers != ModifierKeys.None \|\| !tab.Header.IsKeyboardFocused \|\|[\s\S]*?CurrentTabOwner\(tab\) is not \{ \} owner \|\| !owner.window.IsActive\) return;[\s\S]*?owner.KeyboardTabTarget\(tab, e.Key\) is not \{ \} target \|\| !target.Header.Focus\(\)\) return;\s*if \(CurrentTabOwner\(target\) == owner\) owner.Select\(target\);/);
    assert.match(cefTabbed, /private Tab\? KeyboardTabTarget\(Tab tab, Key key\)[\s\S]*?if \(!AcceptTabEvent\(tab\) \|\| key is not \(Key.Left or Key.Right or Key.Home or Key.End\)\) return null;[\s\S]*?if \(AcceptTabEvent\(tabs\[i\]\)\) return tabs\[i\];\s*return null;/);
    assert.match(cefTabbed, /if \(point.X < tabViewport.HorizontalOffset \|\|\s*point.X >= tabViewport.HorizontalOffset \+ tabViewport.ViewportWidth \|\|\s*point.Y >= tabViewport.ViewportHeight\) return null;/);
    assert.match(cefTabbed, /if \(!browserFullscreen\) tab.Header.BringIntoView\(\);/);
    assert.match(cefTabbed, /tabViewport.Visibility = addressRow.Visibility = strip.Visibility = toolbar.Visibility =\s*enabled \? Visibility.Collapsed : Visibility.Visible;/);
    assert.match(cefTabbed, /KeyboardTabTarget\(second, Key.Left\) != first[\s\S]*?Scrollable tab layout and header keyboard targets preserved the selected native view/);
    const keyboardTarget = cefTabbed.slice(cefTabbed.indexOf('private Tab? KeyboardTabTarget('), cefTabbed.indexOf('private bool CanMoveTab('));
    assert.doesNotMatch(keyboardTarget, /CefNative\.|\.View\.|\.Navigate\(|\.Focus\(|\.Dispose\(|File\.|Directory\./);
});


test('CEF prospective appearance payload is bounded versioned data without persistence authority', () => {
    assert.match(cefTabbed, /private static class ChromePreferencesCodec\s*\{\s*internal const int MaximumBytes = 256;/);
    assert.match(cefTabbed, /internal static byte\[\] Encode\(ChromePreferences preferences\)[\s\S]*?preferences.CompactTabs \? "true" : "false";[\s\S]*?preferences.ShowZoomControls \? "true" : "false";[\s\S]*?Encoding.UTF8.GetBytes/);
    assert.match(cefTabbed, /preferences = null;\s*if \(payload.Length == 0 \|\| payload.Length > MaximumBytes\) return false;/);
    assert.match(cefTabbed, /JsonDocument.Parse\(payload, new JsonDocumentOptions \{ MaxDepth = 2 \}\);[\s\S]*?document.RootElement.ValueKind != JsonValueKind.Object/);
    assert.match(cefTabbed, /case "version":\s*if \(versionSeen \|\| property.Value.ValueKind != JsonValueKind.Number \|\|\s*property.Value.GetRawText\(\) != "1"\) return false;/);
    assert.match(cefTabbed, /case "compactTabs":\s*if \(compact.HasValue \|\| property.Value.ValueKind is not \(JsonValueKind.True or JsonValueKind.False\)\)/);
    assert.match(cefTabbed, /case "showZoomControls":\s*if \(zoom.HasValue \|\| property.Value.ValueKind is not \(JsonValueKind.True or JsonValueKind.False\)\)/);
    assert.match(cefTabbed, /default:\s*return false;\s*\}\s*\}\s*if \(!versionSeen \|\| !compact.HasValue \|\| !zoom.HasValue\) return false;\s*preferences = new ChromePreferences\(compact.Value, zoom.Value\);/);
    assert.match(cefTabbed, /catch \(JsonException\)\s*\{\s*return false;/);
    assert.match(cefTabbed, /if \(!ProbeFixtureChromePreferencesCodec\(\) \|\| session.Preferences != previousPreferences\)[\s\S]*?Appearance payload roundtripped all four combinations and rejected malformed or foreign settings without publishing/);
    assert.match(cefTabbed, /for \(int length = 0; length < bytes.Length; length\+\+\)\s*if \(ChromePreferencesCodec.TryDecode\(bytes.AsMemory\(0, length\), out var truncated\) \|\|\s*truncated is not null\) return false;/);
    const codec = cefTabbed.slice(cefTabbed.indexOf('private static class ChromePreferencesCodec'), cefTabbed.indexOf('// Synthetic memory-only store.'));
    assert.doesNotMatch(codec, /File\.|Directory\.|Path\.|Registry\.|CefNative\.|BrowserData|BrowserSession|startupEnabled|NetworkSettings|SecuritySettings|\.Navigate\(|\.Save\(/);
    assert.equal((codec.match(/preferences = new ChromePreferences\(/g) ?? []).length, 1);
});


test('CEF synthetic appearance transaction requires a restored baseline and commit before publication', () => {
    assert.match(cefTabbed, /private sealed class FixtureChromePreferencesStore[\s\S]*?payload = initial.ToArray\(\);[\s\S]*?Read\(\) => \(revision, \(byte\[\]\)payload.Clone\(\)\);/);
    assert.match(cefTabbed, /internal bool IsCurrent\(ulong expected\) => !retired && revision == expected;/);
    assert.match(cefTabbed, /if \(writing \|\| !IsCurrent\(expected\) \|\| revision == ulong.MaxValue \|\|[\s\S]*?writing = true;[\s\S]*?byte\[\] next = candidate.ToArray\(\);[\s\S]*?!ChromePreferencesCodec.TryDecode\(next, out _\) \|\| !authorized\(\) \|\|\s*!IsCurrent\(expected\) \|\| RejectWrite\) return false;\s*payload = next;\s*revision\+\+;/);
    assert.match(cefTabbed, /finally \{ writing = false; \}/);
    assert.match(cefTabbed, /internal bool TryRestore\(Func<bool> authorized\)[\s\S]*?var snapshot = store.Read\(\);\s*if \(!ChromePreferencesCodec.TryDecode\(snapshot.Payload, out var decoded\) \|\|\s*!authorized\(\) \|\| !store.IsCurrent\(snapshot.Revision\)\) return false;\s*Current = decoded;\s*observedRevision = snapshot.Revision;/);
    assert.match(cefTabbed, /internal bool TrySave\(ChromePreferences requested, Func<bool> authorized\)\s*\{\s*if \(busy \|\| observedRevision is not \{ \} expected \|\| !store.IsCurrent\(expected\)\) return false;/);
    assert.match(cefTabbed, /if \(!authorized\(\)\) return false;\s*if \(!store.TryReplace\(expected, ChromePreferencesCodec.Encode\(requested\), authorized\)\) return false;[\s\S]*?Current = requested;\s*observedRevision = expected \+ 1;/);
    assert.match(cefTabbed, /other.TrySave\(defaults, static \(\) => true\) \|\| other.Current != defaults[\s\S]*?store.Retire\(\);[\s\S]*?fresh.TryRestore\(static \(\) => true\)/);
    assert.match(cefTabbed, /if \(!ProbeFixtureChromePreferencesTransaction\(\) \|\| session.Preferences != previousPreferences\)[\s\S]*?Synthetic appearance transaction preserved failed writes and rejected stale revisions and revoked authority/);
    const transaction = cefTabbed.slice(cefTabbed.indexOf('// Synthetic memory-only store.'), cefTabbed.indexOf('private sealed class DevelopmentSession'));
    assert.doesNotMatch(transaction, /File\.|Directory\.|Path\.|Registry\.|CefNative\.|BrowserData|BrowserSession|startupEnabled|NetworkSettings|SecuritySettings|\.Navigate\(|\.Save\(/);
    assert.equal((transaction.match(/payload = next;/g) ?? []).length, 1);
});


const sharedMigration = await readFile('apps/desktop/Engine/CefLibraryMigrationProjection.cs', 'utf8');
const sharedPageEntry = await readFile('apps/desktop/PageEntry.cs', 'utf8');
const migrationSmokeProject = await readFile('apps/cef-smoke/wpf/Veil.Cef.WpfSmoke.csproj', 'utf8');
const migrationCoreProject = await readFile('tests/security/NetworkPolicyCheck/NetworkPolicyCheck.csproj', 'utf8');

test('CEF synthetic library migration plans detached flat metadata without publication', () => {
    assert.match(sharedPageEntry, /internal sealed record PageEntry\(string Title, string Url, DateTimeOffset Visited, Guid\? FolderId = null\)/);
    assert.doesNotMatch(cefTabbed, /\bLegacyFixtureEntry\b/);
    for (const project of [migrationSmokeProject, migrationCoreProject]) {
        assert.match(project, /<Compile Include="[^"]*\/desktop\/PageEntry\.cs"/);
        assert.match(project, /<Compile Include="[^"]*\/desktop\/BookmarkPolicy\.cs"/);
        assert.match(project, /<Compile Include="[^"]*\/desktop\/Engine\/CefLibraryMigrationProjection\.cs"/);
    }
    const migration = cefTabbed.slice(cefTabbed.indexOf('private bool TryPlanFixtureLibraryMigration('), cefTabbed.indexOf('private bool CanBookmark('));
    assert.match(migration, /IReadOnlyList<PageEntry> sourceBookmarks,\s*IReadOnlyList<PageEntry> sourceHistory/);
    assert.match(migration, /plan = null;\s*if \(fixture is null \|\| !session.IsFixture \|\| shuttingDown \|\| windowClosed \|\| !engine.IsReady \|\|\s*!CefLibraryMigrationProjection.TryPlan\(sourceBookmarks, sourceHistory, Array.Empty<BookmarkFolder>\(\),\s*IsFixtureBookmarkUrl, out var projected\) \|\| projected is null\) return false;/);
    assert.match(migration, /projected.Bookmarks.Select\(entry => new FixtureBookmark\(entry.Title, entry.Url\)\).ToList\(\);/);
    assert.match(migration, /projected.History.Select\(entry => new MigratedFixtureVisit\(entry.Title, entry.Url, entry.Visited\)\).ToList\(\);/);
    assert.match(migration, /plan = new FixtureLibraryMigrationPlan\(proposedBookmarks.AsReadOnly\(\), proposedVisits.AsReadOnly\(\)\);\s*return true;/);
    assert.match(cefTabbed, /if \(!ProbeFixtureLibraryMigration\(Url\("\/tabs-first"\), Url\("\/tabs-second"\)\)[\s\S]*?Synthetic library migration planned flat bookmarks and repeated visits without applying or opening data/);
    assert.match(cefTabbed, /return bookmarks.SequenceEqual\(originalBookmarks\) && visits.SequenceEqual\(originalVisits\);/);
    assert.doesNotMatch(migration, /File\.|Directory\.|Path\.|Registry\.|CefNative\.|BrowserData|BrowserSession|\.Navigate\(|\.Save\(|bookmarks\.(?:Add|Clear|Remove)|visits\.(?:Add|Clear|Remove)|new FixtureVisit\(/);
    assert.equal((migration.match(/plan = new FixtureLibraryMigrationPlan\(/g) ?? []).length, 1);
});

test('shared migration projection validates detached metadata and preserves folder and visit identity', () => {
    assert.match(sharedMigration, /MaximumBookmarks = 64;/);
    assert.match(sharedMigration, /MaximumHistory = 128;/);
    assert.match(sharedMigration, /MaximumFolders = 64;/);
    assert.match(sharedMigration, /plan = null;\s*if \(bookmarks.Count > MaximumBookmarks \|\| history.Count > MaximumHistory \|\|\s*folders.Count > MaximumFolders\) return false;/);
    assert.match(sharedMigration, /var b = bookmarks.ToList\(\);\s*var h = history.ToList\(\);\s*var f = folders.ToList\(\);/);
    assert.match(sharedMigration, /b.Count > MaximumBookmarks \|\| h.Count > MaximumHistory \|\| f.Count > MaximumFolders/);
    assert.match(sharedMigration, /entry is not null &&\s*!string.IsNullOrWhiteSpace\(entry.Title\) && entry.Title.Length <= 120 &&\s*!entry.Title.Any\(char.IsControl\) && !string.IsNullOrWhiteSpace\(entry.Url\) &&\s*entry.Url.Length <= 2048 && entry.Url == entry.Url.Trim\(\) &&\s*!entry.Url.Any\(char.IsControl\) && allowedUrl\(entry.Url\);/);
    assert.match(sharedMigration, /!b.All\(Valid\) \|\| !h.All\(e => Valid\(e\) && e.FolderId is null\) \|\|\s*!BookmarkPolicy.Valid\(f, b\)/);
    assert.match(sharedMigration, /b.Select\(e => e.Url\).Distinct\(StringComparer.Ordinal\).Count\(\) != b.Count/);
    assert.match(sharedMigration, /plan = new CefLibraryProjection\(b.AsReadOnly\(\), h.AsReadOnly\(\), f.AsReadOnly\(\)\);\s*return true;/);
    assert.equal((sharedMigration.match(/plan = new CefLibraryProjection\(/g) ?? []).length, 1);
    assert.doesNotMatch(sharedMigration, /File\.|Directory\.|Path\.|Registry\.|CefNative\.|BrowserData|BrowserSession|\.Navigate\(|\.Save\(|new FixtureVisit\(|history\.(?:Add|Clear|Remove)|bookmarks\.(?:Add|Clear|Remove)|folders\.(?:Add|Clear|Remove)/);
});


test('CEF synthetic library migration appends both collections as one detached revision', () => {
    const transaction = cefTabbed.slice(cefTabbed.indexOf('// Detached, synchronous fixture transaction.'), cefTabbed.indexOf('// Detached synthetic projection'));
    assert.match(transaction, /if \(busy \|\| retired \|\| !ReferenceEquals\(current, expected\)/);
    assert.match(transaction, /expected.Revision == ulong.MaxValue \|\|[\s\S]*?incoming.Bookmarks.Count == 0 && incoming.Visits.Count == 0/);
    assert.match(transaction, /incoming.Bookmarks.Count > FixtureBookmarkLimit - expected.Bookmarks.Count \|\|[\s\S]*?incoming.Visits.Count > FixtureHistoryLimit - expected.Visits.Count/);
    assert.match(transaction, /if \(!authorized\(\)\) return false;[\s\S]*?expected.Bookmarks.Concat\(incoming.Bookmarks\).ToList\(\);[\s\S]*?Distinct\(StringComparer.Ordinal\).Count\(\) !=[\s\S]*?mergedBookmarks.Count\) return false;/);
    assert.match(transaction, /expected.Visits.Concat\(incoming.Visits\).ToList\(\);[\s\S]*?new FixtureMigrationSnapshot\(expected.Revision \+ 1,[\s\S]*?mergedBookmarks.AsReadOnly\(\), mergedVisits.AsReadOnly\(\)\);/);
    assert.match(transaction, /if \(!authorized\(\) \|\| retired \|\| !ReferenceEquals\(current, expected\) \|\| rejectWrite\) return false;\s*current = candidate;\s*return true;/);
    assert.match(transaction, /catch \(InvalidOperationException\)\s*\{\s*return false;\s*\}\s*finally \{ busy = false; \}/);
    assert.equal((transaction.match(/current = candidate;/g) ?? []).length, 1);
    assert.doesNotMatch(transaction, /File\.|Directory\.|Path\.|Registry\.|CefNative\.|BrowserData|BrowserSession|\.Navigate\(|\.Save\(|new FixtureVisit\(/);
    assert.match(cefTabbed, /if \(!ProbeFixtureLibraryMigrationTransaction\(Url\("\/tabs-first"\), Url\("\/tabs-second"\)\)[\s\S]*?Synthetic library transaction committed both detached collections and refused collisions and stale authority/);
    assert.match(cefTabbed, /retiring.TryAppend\(retiringBaseline, initial, Authorized\)\) return false;\s*return bookmarks.SequenceEqual\(beforeBookmarks\) && visits.SequenceEqual\(beforeVisits\);/);
});


test('shared CEF migration store publishes all three detached collections together', async () => {
    const store = await readFile('apps/desktop/Engine/CefLibraryMigrationStore.cs', 'utf8');
    assert.match(sharedMigration, /internal sealed record CefLibraryMigrationSnapshot\(ulong Revision, CefLibraryProjection Data\)/);
    assert.match(store, /Environment.CurrentManagedThreadId != ownerThread \|\| editing \|\|[\s\S]*?!Current\(expected\) \|\| expected.Revision == ulong.MaxValue/);
    assert.match(store, /lock \(publication\)\s*\{\s*retired = true;\s*ClearPreview\(\);/);
    assert.match(store, /!authorized\(\) \|\| !Current\(expected\)/);
    assert.match(store, /CefLibraryMigrationProjection.TryPlan\(incoming.Bookmarks, incoming.History, incoming.Folders,[\s\S]*?detached.Folders.Count > CefLibraryMigrationProjection.MaximumFolders - old.Folders.Count/);
    assert.match(store, /CefLibraryMigrationProjection.TryPlan\(old.Bookmarks.Concat\(detached.Bookmarks\).ToArray\(\),\s*old.History.Concat\(detached.History\).ToArray\(\),\s*old.Folders.Concat\(detached.Folders\).ToArray\(\)/);
    assert.match(store, /var candidate = new CefLibraryMigrationSnapshot\(expected.Revision \+ 1, combined\);\s*if \(!authorized\(\)\) return false;\s*lock \(publication\)\s*\{\s*if \(retired \|\| !ReferenceEquals\(current, expected\)\) return false;\s*current = candidate;/);
    assert.equal((store.match(/current = candidate;/g) ?? []).length, 1);
    assert.match(store, /catch \(Exception error\) when \(RecoverableFailure.Is\(error\)\) \{ return false; \}\s*finally \{ editing = false; \}/);
    assert.doesNotMatch(store, /File\.|Directory\.|Path\.|Registry\.|CefNative\.|BrowserData|BrowserSession|\.Navigate\(|\.Save\(/);
    const probe = cefTabbed.slice(cefTabbed.indexOf('private bool ProbeSharedLibraryMigrationStore('), cefTabbed.indexOf('private bool ProbeFixtureLibraryMigrationTransaction('));
    assert.match(probe, /new CefLibraryMigrationStore\(IsFixtureBookmarkUrl\)/);
    assert.match(probe, /store.TryAppend\(saved, collision, Authorized\) \|\| !ReferenceEquals\(store.Read\(\), saved\)/);
    assert.match(cefTabbed, /private bool ProbeFixtureLibraryMigrationTransaction\([^\n]+\)\s*\{\s*if \(!ProbeSharedLibraryMigrationStore\(firstUrl, secondUrl\)\) return false;/);
});


test('CEF migration preview requires the exact issued object and fresh source before append', async () => {
    const store = await readFile('apps/desktop/Engine/CefLibraryMigrationStore.cs', 'utf8');
    const preview = store.slice(store.indexOf('internal CefMigrationPreviewStatus Preview('), store.indexOf('internal bool Cancel('));
    const confirmation = store.slice(store.indexOf('internal bool Confirm('), store.indexOf('// Incoming data must be independently valid'));
    assert.match(preview, /lock \(publication\) ClearPreview\(\);/);
    assert.match(preview, /CefMigrationPreviewStatus.BookmarkCollision/);
    assert.match(preview, /CefMigrationPreviewStatus.FolderCollision/);
    assert.match(preview, /CefMigrationPreviewStatus.Capacity/);
    assert.match(preview, /pendingPreview = preview;\s*pendingDestination = expected;\s*pendingSource = source;/);
    assert.doesNotMatch(preview, /current =|TryAppend\(/);
    assert.match(confirmation, /retired \|\| preview is null \|\| !ReferenceEquals\(pendingPreview, preview\)/);
    assert.match(confirmation, /expected = pendingDestination;\s*source = pendingSource;\s*ClearPreview\(\);/);
    assert.match(confirmation, /!Current\(expected\)[\s\S]*?return TryAppend\(expected, source, \(\) =>/);
    assert.match(confirmation, /!authorized\(\) \|\|[\s\S]*?TryPlan\(freshSource.Bookmarks, freshSource.History, freshSource.Folders/);
    assert.match(confirmation, /return SameProjection\(source, observed\);/);
    assert.match(store, /SameEntries\(a.Bookmarks, b.Bookmarks\) && SameEntries\(a.History, b.History\) &&\s*a.Folders.SequenceEqual\(b.Folders\)/);
    assert.match(store, /pair.First.Visited.EqualsExact\(pair.Second.Visited\)/);
    assert.match(store, /current = candidate;\s*ClearPreview\(\);/);
    assert.match(cefTabbed, /reviewStore.Cancel\(preview\)[\s\S]*?!reviewStore.Confirm\(preview, addition, Authorized\)/);
});


test('fixture migration dialog requires explicit confirmation and retires on owner shutdown', async () => {
    const panel = await readFile('apps/cef-smoke/wpf/FixtureMigrationReviewPanel.cs', 'utf8');
    assert.match(panel, /ConfirmButton \{ get; \} = new\(\) \{ Content = "이전 확인", IsEnabled = false/);
    assert.match(panel, /ConfirmButton.Click \+= \(_, _\) => Confirm\(\);\s*CancelButton.Click \+= \(_, _\) => Cancel\(\);/);
    assert.match(panel, /store.Preview\(source\(\), authorized, out pending\)/);
    assert.match(panel, /status != CefMigrationPreviewStatus.Ready \|\| pending is null[\s\S]*?return;[\s\S]*?ConfirmButton.IsEnabled = true;/);
    const confirm = panel.slice(panel.indexOf('private void Confirm()'), panel.indexOf('internal void Cancel()'));
    assert.match(confirm, /if \(finished \|\| pending is not \{ \} preview\) return;\s*finished = true;/);
    assert.match(confirm, /Committed = authorized\(\) && store.Confirm\(preview, source\(\), authorized\);/);
    assert.match(confirm, /finally \{ store.Cancel\(preview\); \}/);
    assert.match(panel, /if \(pending is \{ \} preview\) store.Cancel\(preview\);\s*pending = null;/);
    assert.doesNotMatch(panel, /File\.|Directory\.|Path\.|Registry\.|CefNative\.|BrowserData|BrowserSession|\.Navigate\(|\.Save\(|\.TryAppend\(/);
    const dialog = cefTabbed.slice(cefTabbed.indexOf('private void OpenFixtureMigrationDialog('), cefTabbed.indexOf('private void RenderFixtureEntries<T>'));
    assert.match(dialog, /fixture is null \|\| !session.IsFixture \|\| !authorized\(\) \|\|\s*shuttingDown \|\| windowClosed \|\| fixtureMigrationDialog is not null/);
    assert.match(dialog, /bool Current\(\) => !shuttingDown && !windowClosed && engine.IsReady && authorized\(\);/);
    assert.match(dialog, /new FixtureMigrationReviewPanel\(fixtureMigrationDestination, Source, Current\)/);
    assert.match(dialog, /dialog.Closed \+= \(_, _\) =>\s*\{\s*panel.Cancel\(\);/);
    assert.match(dialog, /if \(e.Key == Key.Escape\) \{ e.Handled = true; dialog.Close\(\); \}/);
    assert.match(cefTabbed, /migration.Click \+= \(_, _\) => OpenFixtureMigrationDialog\(Authorized\);/);
    assert.match(cefTabbed, /if \(!ProbeFixtureMigrationReviewPanel\(firstUrl, secondUrl\)\) return false;/);
    assert.match(cefTabbed, /canceled.CancelButton.RaiseEvent\(new RoutedEventArgs\(Button.ClickEvent\)\);[\s\S]*?canceled.ConfirmButton.RaiseEvent/);
});
