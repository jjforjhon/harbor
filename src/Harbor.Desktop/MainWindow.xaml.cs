using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using Harbor.Core.Security;
using Harbor.Core.Services;
using Harbor.Desktop.Bridge;
using Harbor.Desktop.Native;
using Microsoft.Web.WebView2.Core;

namespace Harbor.Desktop;

public partial class MainWindow : Window
{
    private const string VirtualOrigin = VirtualOriginGuard.VirtualOrigin;
    private const string VirtualUrl = VirtualOrigin + "/index.html";

    private readonly VaultService _vault;
    private readonly SecureClipboardService _clipboard;
    private readonly RpcDispatcher _dispatcher;
    private readonly DispatcherTimer _idleTimer;
    private readonly string _wwwrootPath;
    private readonly string _webViewDataPath;
    private bool _webViewReady;
    private bool _darkMode;

    private static readonly Dictionary<string, string> MimeMap = new(StringComparer.OrdinalIgnoreCase)
    {
        [".html"] = "text/html; charset=utf-8",
        [".js"] = "application/javascript; charset=utf-8",
        [".css"] = "text/css; charset=utf-8",
        [".svg"] = "image/svg+xml",
        [".png"] = "image/png",
        [".jpg"] = "image/jpeg",
        [".jpeg"] = "image/jpeg",
        [".woff2"] = "font/woff2",
        [".json"] = "application/json; charset=utf-8",
        [".ico"] = "image/x-icon"
    };

    public MainWindow()
    {
        InitializeComponent();

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string appRoot = Path.Combine(localAppData, "Harbor");
        string vaultDir = Path.Combine(appRoot, "vault");
        _webViewDataPath = Path.Combine(appRoot, "webview2");
        _wwwrootPath = Path.Combine(AppContext.BaseDirectory, "wwwroot");

        Directory.CreateDirectory(appRoot);
        PathGuard.ApplyOwnerOnlyDirectoryAcl(appRoot);

        _vault = new VaultService(vaultDir);
        _clipboard = new SecureClipboardService();
        _dispatcher = new RpcDispatcher(_vault, _clipboard, this, ApplyTheme, ApplyScreenCaptureProtection);

        _vault.VaultLocked += OnVaultLocked;
        _clipboard.StatusChanged += status => PostEvent("clipboardTick", status);

        _idleTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(10) };
        _idleTimer.Tick += OnIdleCheck;

        Loaded += OnLoaded;
        Closing += OnClosing;
        Activated += (_, _) => PostEvent("focusChanged", new { focused = true });
        Deactivated += (_, _) => PostEvent("focusChanged", new { focused = false });
        StateChanged += OnWindowStateChanged;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        DwmHelper.ApplyWindowChromeAttributes(this, _darkMode);
        DwmHelper.ApplyScreenCaptureProtection(this, blockCapture: true);
        await InitializeLockedDownWebViewAsync();
        _idleTimer.Start();
    }

    private async Task InitializeLockedDownWebViewAsync()
    {
        if (!Directory.Exists(_wwwrootPath) || !File.Exists(Path.Combine(_wwwrootPath, "index.html")))
        {
            LoadingText.Text = "UI bundle missing (wwwroot/index.html). Build Harbor.UI first.";
            return;
        }

        try
        {
            var options = new CoreWebView2EnvironmentOptions
            {
                // Disable unnecessary background networking and telemetry features inside WebView2.
                AdditionalBrowserArguments = "--disable-background-networking --disable-sync --disable-default-apps --disable-extensions --no-first-run --disable-component-update"
            };

            CoreWebView2Environment env = await CoreWebView2Environment.CreateAsync(
                browserExecutableFolder: null,
                userDataFolder: _webViewDataPath,
                options: options);

            await WebView.EnsureCoreWebView2Async(env);
            CoreWebView2 core = WebView.CoreWebView2;

            // Strict WebView2 security lockdown
            CoreWebView2Settings s = core.Settings;
            s.AreHostObjectsAllowed = false;
            s.AreDefaultContextMenusEnabled = false;
            s.AreDefaultScriptDialogsEnabled = false;
            s.IsStatusBarEnabled = false;
            s.IsPasswordAutosaveEnabled = false;
            s.IsGeneralAutofillEnabled = false;
            s.IsBuiltInErrorPageEnabled = false;
            s.IsZoomControlEnabled = false;
            s.IsPinchZoomEnabled = false;
            s.IsSwipeNavigationEnabled = false;
            s.AreBrowserAcceleratorKeysEnabled = false;
            s.IsWebMessageEnabled = true;
            s.AreDevToolsEnabled = false;

            core.AddWebResourceRequestedFilter($"{VirtualOrigin}/*", CoreWebView2WebResourceContext.All);
            core.AddWebResourceRequestedFilter("http://*", CoreWebView2WebResourceContext.All);
            core.AddWebResourceRequestedFilter("https://*", CoreWebView2WebResourceContext.All);
            core.AddWebResourceRequestedFilter("ws://*", CoreWebView2WebResourceContext.All);
            core.AddWebResourceRequestedFilter("wss://*", CoreWebView2WebResourceContext.All);
            core.AddWebResourceRequestedFilter("file://*", CoreWebView2WebResourceContext.All);
            core.AddWebResourceRequestedFilter("ftp://*", CoreWebView2WebResourceContext.All);
            core.WebResourceRequested += OnWebResourceRequested;
            core.NavigationStarting += OnNavigationStarting;
            core.NewWindowRequested += (_, args) => args.Handled = true;
            core.PermissionRequested += (_, args) => args.State = CoreWebView2PermissionState.Deny;
            core.WebMessageReceived += OnWebMessageReceived;

            core.NavigationCompleted += (_, _) =>
            {
                _webViewReady = true;
                LoadingOverlay.Visibility = Visibility.Collapsed;
            };

            core.Navigate(VirtualUrl);
        }
        catch (Exception ex)
        {
            LoadingText.Text = $"WebView2 initialization failed: {ex.Message}";
        }
    }

    private void OnWebResourceRequested(object? sender, CoreWebView2WebResourceRequestedEventArgs e)
    {
        // Only GET requests against the exact trusted virtual origin are allowed.
        if (!string.Equals(e.Request.Method, "GET", StringComparison.OrdinalIgnoreCase) ||
            !VirtualOriginGuard.IsTrustedVirtualOrigin(e.Request.Uri) ||
            !Uri.TryCreate(e.Request.Uri, UriKind.Absolute, out Uri? uri))
        {
            e.Response = CreateBlockedResponse();
            return;
        }

        string relative = Uri.UnescapeDataString(uri.AbsolutePath).TrimStart('/');
        if (string.IsNullOrEmpty(relative))
        {
            relative = "index.html";
        }

        try
        {
            string fullPath = PathGuard.EnsureContainedPath(_wwwrootPath, relative);
            if (!File.Exists(fullPath))
            {
                e.Response = WebView.CoreWebView2.Environment.CreateWebResourceResponse(
                    new MemoryStream(), 404, "Not Found", BuildSecurityHeaders("text/plain; charset=utf-8"));
                return;
            }

            string ext = Path.GetExtension(fullPath);
            string mime = MimeMap.TryGetValue(ext, out string? mapped) ? mapped : "application/octet-stream";
            byte[] bytes = File.ReadAllBytes(fullPath);
            e.Response = WebView.CoreWebView2.Environment.CreateWebResourceResponse(
                new MemoryStream(bytes, writable: false),
                200,
                "OK",
                BuildSecurityHeaders(mime));
        }
        catch (UnauthorizedAccessException)
        {
            e.Response = CreateBlockedResponse();
        }
    }

    private CoreWebView2WebResourceResponse CreateBlockedResponse() =>
        WebView.CoreWebView2.Environment.CreateWebResourceResponse(
            new MemoryStream(),
            403,
            "Forbidden",
            "Content-Type: text/plain\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store");

    private static string BuildSecurityHeaders(string contentType) =>
        $"Content-Type: {contentType}\r\n" +
        "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; img-src 'self' blob:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n" +
        "X-Content-Type-Options: nosniff\r\n" +
        "Referrer-Policy: no-referrer\r\n" +
        "X-Frame-Options: DENY\r\n" +
        "Cache-Control: no-store";

    private void OnNavigationStarting(object? sender, CoreWebView2NavigationStartingEventArgs e)
    {
        if (!VirtualOriginGuard.IsTrustedVirtualOrigin(e.Uri))
        {
            e.Cancel = true;
        }
    }

    private async void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        // Fail closed: reject null, empty, spoofed subdomain, non-default port, or external origins.
        if (!VirtualOriginGuard.IsTrustedVirtualOrigin(e.Source))
        {
            return;
        }

        string rawJson;
        try
        {
            rawJson = e.TryGetWebMessageAsString();
        }
        catch (ArgumentException)
        {
            return;
        }

        RpcResponse response = await _dispatcher.DispatchAsync(rawJson);
        PostRawJson(JsonSerializer.Serialize(response, RpcJson.SerializerOptions));

        // Keep title bar pill aligned with lock state
        StatusPillText.Text = _vault.IsUnlocked ? "AES-256-GCM Unlocked" : "Offline Vault";
    }

    private void PostEvent(string eventName, object data)
    {
        if (!_webViewReady)
        {
            return;
        }

        string json = JsonSerializer.Serialize(new RpcEvent(eventName, data), RpcJson.SerializerOptions);
        Dispatcher.BeginInvoke(() => PostRawJson(json));
    }

    private void PostRawJson(string json)
    {
        if (WebView.CoreWebView2 is null)
        {
            return;
        }

        WebView.CoreWebView2.PostWebMessageAsString(json);
    }

    private void OnIdleCheck(object? sender, EventArgs e)
    {
        if (!_vault.IsUnlocked)
        {
            return;
        }

        int minutes = _vault.GetStatus().Settings.AutoLockMinutes;
        if (minutes <= 0)
        {
            return;
        }

        if (DwmHelper.GetSystemIdleTime() >= TimeSpan.FromMinutes(minutes))
        {
            _vault.Lock();
            StatusPillText.Text = "Offline Vault";
        }
    }

    private void ApplyTheme(string theme)
    {
        _darkMode = string.Equals(theme, "dark", StringComparison.OrdinalIgnoreCase);
        DwmHelper.ApplyWindowChromeAttributes(this, _darkMode);

        BrushConverter bc = new();
        Brush bg = (Brush)bc.ConvertFromString(_darkMode ? "#191918" : "#F9F8F6")!;
        Brush rail = (Brush)bc.ConvertFromString(_darkMode ? "#141413" : "#F2F0EC")!;
        Brush border = (Brush)bc.ConvertFromString(_darkMode ? "#2E2E2B" : "#E5E2DC")!;
        Brush ink = (Brush)bc.ConvertFromString(_darkMode ? "#F4F3EF" : "#18181B")!;
        Brush muted = (Brush)bc.ConvertFromString(_darkMode ? "#A1A1AA" : "#52525B")!;
        Brush pillBg = (Brush)bc.ConvertFromString(_darkMode ? "#262623" : "#E5E2DC")!;
        Brush accent = (Brush)bc.ConvertFromString(_darkMode ? "#2EA396" : "#0F5C54")!;

        Background = bg;
        RootFrameBorder.BorderBrush = border;
        TitleBar.Background = rail;
        TitleText.Foreground = ink;
        StatusPill.Background = pillBg;
        StatusPillText.Foreground = muted;
        BrandGlyph.Fill = accent;
        MinBtn.Foreground = ink;
        MaxBtn.Foreground = ink;
        CloseBtn.Foreground = ink;
        LoadingOverlay.Background = bg;
        WebView.DefaultBackgroundColor = _darkMode
            ? System.Drawing.Color.FromArgb(25, 25, 24)
            : System.Drawing.Color.FromArgb(249, 248, 246);
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        if (WindowState == WindowState.Maximized)
        {
            RootFrameBorder.BorderThickness = new Thickness(0);
            RootFrameBorder.Padding = new Thickness(6, 6, 6, 6);
            MaxBtn.ToolTip = "Restore";
        }
        else
        {
            RootFrameBorder.BorderThickness = new Thickness(1);
            RootFrameBorder.Padding = new Thickness(0);
            MaxBtn.ToolTip = "Maximize";
        }
    }

    private void OnMinimizeClick(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void OnMaximizeClick(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();

    private void OnVaultLocked()
    {
        Dispatcher.BeginInvoke(() =>
        {
            ApplyScreenCaptureProtection(true);
            ClearWebViewBrowsingData();
        });
        PostEvent("vaultLocked", new { reason = "locked" });
    }

    private void ApplyScreenCaptureProtection(bool blockCapture)
    {
        DwmHelper.ApplyScreenCaptureProtection(this, blockCapture);
    }

    private void ClearWebViewBrowsingData()
    {
        try
        {
            CoreWebView2? core = WebView.CoreWebView2;
            if (core?.Profile is null)
            {
                return;
            }

            _ = core.Profile.ClearBrowsingDataAsync(
                CoreWebView2BrowsingDataKinds.AllDomStorage |
                CoreWebView2BrowsingDataKinds.DiskCache |
                CoreWebView2BrowsingDataKinds.BrowsingHistory |
                CoreWebView2BrowsingDataKinds.DownloadHistory);
        }
        catch
        {
            // Ignore when WebView2 is tearing down.
        }
    }

    private void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        _idleTimer.Stop();
        ClearWebViewBrowsingData();
        _clipboard.Dispose();
        _dispatcher.Dispose();
        _vault.Dispose();
    }
}
