// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics.CodeAnalysis;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Platform;
using Avalonia.Threading;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.NetworkRecovery;
using LockTier.Presentation;
using LockTier.UI.Avalonia;

namespace LockTier.Desktop.Avalonia.MacOS;

[SuppressMessage("Design", "CA1001:Types that own disposable fields should be disposable", Justification = "The Avalonia application lifetime owns shutdown.")]
public partial class App : Application
{
    internal static readonly int[] TrayRetryBackoffSeconds = [1, 2, 4, 8, 15, 15, 15];

    private IClassicDesktopStyleApplicationLifetime? _desktop;
    private ShellViewModel? _shell;
    private MainWindow? _window;
    private TrayNanoFlyoutWindow? _trayFlyout;
    private TrayIcon? _tray;
    private NativeMenuItem? _notificationsItem;
    private MacSingleInstance? _singleInstance;

    /// <summary>Lock taken by <see cref="Program.Main"/> before Avalonia starts; owned (disposed) by the app.</summary>
    internal static MacSingleInstance? SingleInstance { get; set; }

    private MacProtectionSetup? _protection;
    private IDisposable? _storageMaintenance;
    private NativeMenuItem? _daemonStatusItem;
    private NativeMenuItem? _filterStatusItem;
    private readonly List<NativeMenuItem> _installItems = [];
    private readonly List<NativeMenuItem> _activateItems = [];
    private readonly CancellationTokenSource _cancellation = new();
    private volatile bool _exiting;
    private volatile bool _allowExit;

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            try
            {
                Start(desktop);
            }
            catch (Exception exception)
            {
                StartupLog.Write("startup", exception);
                throw;
            }
        }

        base.OnFrameworkInitializationCompleted();
    }

    private void Start(IClassicDesktopStyleApplicationLifetime desktop)
    {
        _desktop = desktop;
        desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var arguments = desktop.Args ?? [];
        StartupLog.Write(
            "startup",
            $"LockTier {typeof(App).Assembly.GetName().Version} pid={Environment.ProcessId} base={AppContext.BaseDirectory}");

        // The lock was taken in Program.Main; bind the show socket first, before anything heavy,
        // so a second launch finds it as early as possible (it retries once after 300 ms).
        if (SingleInstance is not null)
        {
            _singleInstance = SingleInstance;
            SingleInstance = null;
        }
        else
        {
            _singleInstance = new MacSingleInstance();
            if (!_singleInstance.TryAcquire())
            {
                var delivered = _singleInstance.SignalExistingAsync(MacSingleInstance.SignalRetryDelay).GetAwaiter().GetResult();
                StartupLog.Write("startup", $"Another LockTier instance is running; show signal delivered={delivered}.");
                _singleInstance.Dispose();
                _singleInstance = null;
                desktop.Shutdown();
                return;
            }
        }

        _singleInstance.Listen(ShowWindow);

        _ = Task.Run(() =>
        {
            // LockTier-managed hooks for detected harnesses, off the UI thread so the window is not held
            // back. User-authored hooks are preserved. It still finishes before protection is provisioned.
            AgentHookMaintenance.RunInBackground(
                AgentHookMaintenance.ProvisionDetectedHooks,
                exception => StartupLog.Write("hooks", exception.Message)).GetAwaiter().GetResult();

            try
            {
                var protection = ProtectionProvisioner.ProvisionAtStartup();
                if (protection is not null)
                {
                    PrivacyShieldProvisioner.EnsureAppliedIfPendingAsync(CancellationToken.None)
                        .GetAwaiter()
                        .GetResult();
                    if (!LiteModuleRuntime.IsStrictOfflineActive())
                    {
                        _ = LiteModuleRuntime.TryEnsureMembridgedStarted();
                    }

                    var configPath = TraderShieldProvisioner.ResolveConfigPath();
                    TraderShieldProvisioner.ApplyToFile(configPath);
                    HermesPluginSettings.ApplyToFile(configPath);
                }
            }
#pragma warning disable CA1031 // Startup provisioning is best-effort.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                StartupLog.Write("protection", exception.Message);
            }
        });

        // macOS always talks to the locktierd launchd daemon over /var/run/locktier/locktier.sock. There is
        // no in-process fallback monitor: pages show the offline state until the daemon runs.
        var client = new ServicePipeClient();
        IConnectionSnapshotSource source = new ServiceSnapshotSource(client);
        var serviceProbe = new ServiceStatusProbe(client);

        var interaction = new AvaloniaUserInteraction(() => _window);
        var theme = new MacThemeService();
        theme.AttachToPlatform(this);
        RequestedThemeVariant = MacThemeService.VariantFor(theme.Current);
        var protector = new KeychainApiKeyProtector();

        // Recovery needs the daemon because DNS and filter-rule writes require root. It uses a
        // longer request timeout than the read-only UI commands.
        var networkRecovery = new NetworkRecoveryClient(
            new ServicePipeClient(requestTimeout: NetworkRecoveryClient.DefaultRequestTimeout));

        _shell = new ShellViewModel(
            source,
            new AvaloniaUiTimerFactory(),
            serviceProbe,
            client,
            interaction,
            new DesktopProcessActions(),
            theme,
            new MacAutostartService(),
            protector,
            new MacDnsAdapterHelper(),
            new AvaloniaSecurityDialogs(() => _window),
            new AvaloniaShellActions(() => desktop.Shutdown()),
            new AvaloniaBlackboxDialogs(() => _window),
            new LockTier.Persistence.AgentSessionReader(),
            visualEffects: new PersistentVisualEffectsService(),
            restoreNetwork: networkRecovery.RestoreAsync,
            uiModeService: new PersistentUiModeService());

        _shell.RequestShowMainWindow = ShowWindow;
        _shell.PropertyChanged += OnShellPropertyChanged;
        NotificationSettingsStore.Changed += OnNotificationSettingsChanged;
        LockTierAlertService.Configure(
            () => _window,
            ShowWindow,
            (page, focusApps) => _shell?.NavigateToPage(page, focusApps),
            allowWhenWindowNull: true);
        desktop.ShutdownRequested += (_, _) => _allowExit = true;

        if (this.TryGetFeature<IActivatableLifetime>() is { } activatable)
        {
            // Clicking the Dock icon of a running app with no visible window reopens it.
            activatable.Activated += (_, eventArgs) =>
            {
                if (eventArgs.Kind == ActivationKind.Reopen)
                {
                    ShowWindow();
                }
            };
        }

        _protection = new MacProtectionSetup(serviceProbe, new FilterExtensionManager(), interaction);
        _protection.Changed += OnProtectionChanged;

        var autostartArgument = HasArgument(arguments, "--autostart");
        var startMinimized = HasArgument(arguments, "--start-minimized") ||
                             (autostartArgument && new StartupSettingsStore().Load().StartMinimized);

        StartNetworkRecovery(networkRecovery);
        _storageMaintenance = ModuleStorageMaintenance.StartPeriodic();

        if (startMinimized)
        {
            _shell.SetPresentationVisible(false);
            _shell.Start();
            CreateApplicationMenu(desktop);
            CreateTrayIcon(desktop);
        }
        else
        {
            var window = EnsureMainWindow(desktop);
            _shell.SetPresentationVisible(true);
            _shell.Start();
            window.Show();
            CreateApplicationMenu(desktop);
            CreateTrayIcon(desktop);
        }

        if (_tray is null)
        {
            Dispatcher.UIThread.Post(async () =>
            {
                try
                {
                    foreach (var delaySeconds in TrayRetryBackoffSeconds)
                    {
                        await Task.Delay(TimeSpan.FromSeconds(delaySeconds)).ConfigureAwait(true);
                        if (_exiting || _tray is not null)
                        {
                            return;
                        }

                        CreateTrayIcon(desktop);
                        if (_tray is not null)
                        {
                            return;
                        }
                    }

                    if (_tray is null && !_exiting)
                    {
                        ShowWindow();
                    }
                }
#pragma warning disable CA1031 // Guard async UI-thread dispatch from unobserved crashes.
                catch (Exception)
#pragma warning restore CA1031
                {
                }
            });
        }

        var firstRun = !startMinimized && !autostartArgument && !OnboardingStore.IsCompleted;
        Dispatcher.UIThread.Post(async () =>
        {
            try
            {
                if (firstRun && _window is { } firstRunWindow)
                {
                    await FirstRunDialog.ShowAsync(firstRunWindow, protector).ConfigureAwait(true);
                }

                if (autostartArgument || startMinimized)
                {
                    await _protection.RefreshAsync(_cancellation.Token).ConfigureAwait(true);
                }
                else
                {
                    await _protection.RunStartupChecksAsync(_cancellation.Token).ConfigureAwait(true);
                }
            }
            catch (OperationCanceledException)
            {
            }
#pragma warning disable CA1031 // A failed setup check must never take the window down.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                StartupLog.Write("setup", exception);
            }
        });

        desktop.Exit += (_, _) => Cleanup();
    }

    /// <summary>
    /// Asks the daemon to save the machine baseline once. The daemon also captures at its own
    /// start; this call is an idempotent fallback for a daemon that was already running. A failure
    /// is logged and later reported truthfully as "no saved state"; it never changes the network.
    /// </summary>
    private static void StartNetworkRecovery(NetworkRecoveryClient recovery)
    {
        _ = Task.Run(async () =>
        {
            int[] retryDelaysSec = [0, 5, 10, 20];
            for (var attempt = 0; attempt < retryDelaysSec.Length; attempt++)
            {
                if (retryDelaysSec[attempt] > 0)
                {
                    await Task.Delay(TimeSpan.FromSeconds(retryDelaysSec[attempt])).ConfigureAwait(false);
                }

                try
                {
                    var result = await recovery.CaptureAsync(CancellationToken.None).ConfigureAwait(false);
                    if (result.Status is NetworkRecoveryStatus.Succeeded or NetworkRecoveryStatus.AlreadyCaptured)
                    {
                        return;
                    }

                    if (attempt == retryDelaysSec.Length - 1)
                    {
                        StartupLog.Write(
                            "recovery",
                            $"Recovery baseline not saved: {result.Status}. " + NetworkRecoveryText.Problems(result.Problems));
                    }
                }
                catch (Exception exception) when (exception is
                             InvalidOperationException or UnauthorizedAccessException or IOException or TimeoutException)
                {
                    if (attempt == retryDelaysSec.Length - 1)
                    {
                        StartupLog.Write("recovery", $"Recovery baseline request failed: {exception.Message}");
                    }
                }
            }
        });
    }

    private static bool HasArgument(IEnumerable<string> arguments, string expected) =>
        arguments.Any(argument =>
            string.Equals(argument, expected, StringComparison.OrdinalIgnoreCase));

    private MainWindow EnsureMainWindow(IClassicDesktopStyleApplicationLifetime desktop)
    {
        if (_window is not null)
        {
            return _window;
        }

        var window = new MainWindow { DataContext = _shell };
        _window = window;
        desktop.MainWindow = window;
        window.Activated += (_, _) => _trayFlyout?.HideFlyout();
        // Upstream 1.3.1: pages and traffic sampling pause while the window is hidden or minimized.
        window.PropertyChanged += (_, change) =>
        {
            if (change.Property == Visual.IsVisibleProperty || change.Property == Window.WindowStateProperty)
            {
                _shell?.SetPresentationVisible(window.IsVisible && window.WindowState != WindowState.Minimized);
            }
        };
        window.Closing += (_, args) =>
        {
            if (_allowExit)
            {
                return;
            }

            if (_tray is null || !TraySettingsStore.Enabled)
            {
                _allowExit = true;
                desktop.Shutdown();
                return;
            }

            // macOS convention: closing the window keeps LockTier in the menu bar.
            args.Cancel = true;
            window.Hide();
        };
        return window;
    }

    private void OnShellPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ShellViewModel.DefenseVisualState))
        {
            Dispatcher.UIThread.Post(UpdateTrayIconVisual);
        }
    }

    private void OnNotificationSettingsChanged(object? sender, EventArgs e)
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (_notificationsItem is not null)
            {
                _notificationsItem.IsChecked = NotificationSettingsStore.Enabled;
            }
        });
    }

    private void UpdateTrayIconVisual()
    {
        if (_tray is null || _exiting)
        {
            return;
        }

        try
        {
            var visualState = _shell?.DefenseVisualState ?? 0;
            var iconUri = visualState switch
            {
                2 => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-tray-active.png"),
                1 => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-tray-partial.png"),
                _ => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-tray-inactive.png"),
            };
            var iconKey = iconUri.ToString();
            if (!_trayIconCache.TryGetValue(iconKey, out var cachedIcon))
            {
                using var iconStream = AssetLoader.Open(iconUri);
                cachedIcon = new WindowIcon(iconStream);
                _trayIconCache[iconKey] = cachedIcon;
            }

            _tray.Icon = cachedIcon;
            _tray.ToolTipText = visualState switch
            {
                2 => "LockTier — All Defenses Active",
                1 => "LockTier — Partial / Degraded Protection",
                _ => "LockTier — All Defenses Off",
            };
        }
#pragma warning disable CA1031
        catch (Exception)
#pragma warning restore CA1031
        {
        }
    }

    private void ShowWindow() => Dispatcher.UIThread.Post(ShowWindowCore);

    private void ShowWindowCore()
    {
        if (_exiting || _desktop is null || _shell is null)
        {
            return;
        }

        var window = EnsureMainWindow(_desktop);
        _desktop.MainWindow = window;
        _trayFlyout?.HideFlyout();
        if (!window.IsVisible)
        {
            window.Show();
        }

        window.WindowState = WindowState.Normal;
        window.Activate();
    }

    private void ToggleTrayFlyout() => Dispatcher.UIThread.Post(() =>
    {
        if (_exiting || _shell is null)
        {
            return;
        }

        _trayFlyout ??= new TrayNanoFlyoutWindow(_shell, ShowWindow);
        _trayFlyout.ToggleFromTrayClick();
    });

    private void ShowAbout()
    {
        ShowWindow();
        Dispatcher.UIThread.Post(() => _shell?.NavigateToPage(typeof(AboutLockTierPageViewModel)));
    }

    private void InstallDaemon() => Dispatcher.UIThread.Post(async () =>
    {
        if (_protection is null)
        {
            return;
        }

        ShowWindowCore();
        try
        {
            await _protection.RefreshAsync(_cancellation.Token).ConfigureAwait(true);
            if (_protection.Daemon == DaemonState.Running)
            {
                await new AvaloniaUserInteraction(() => _window)
                    .ShowMessageAsync("LockTier background service", _protection.DaemonSummary, _cancellation.Token)
                    .ConfigureAwait(true);
                return;
            }

            await _protection.InstallDaemonAsync(fromStartup: false, _cancellation.Token).ConfigureAwait(true);
        }
#pragma warning disable CA1031 // A menu action must report, not crash.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            StartupLog.Write("daemon", exception);
        }
    });

    private void ActivateFilter() => Dispatcher.UIThread.Post(async () =>
    {
        if (_protection is null)
        {
            return;
        }

        ShowWindowCore();
        try
        {
            await _protection.ActivateFilterAsync(_cancellation.Token).ConfigureAwait(true);
        }
#pragma warning disable CA1031 // A menu action must report, not crash.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            StartupLog.Write("sysext", exception);
        }
    });

    private readonly Dictionary<string, WindowIcon> _trayIconCache = new(StringComparer.Ordinal);

    private void OnProtectionChanged(object? sender, EventArgs e) =>
        Dispatcher.UIThread.Post(UpdateStatusItems);

    private void UpdateStatusItems()
    {
        if (_exiting || _protection is null)
        {
            return;
        }

        if (_daemonStatusItem is not null)
        {
            _daemonStatusItem.Header = _protection.DaemonSummary;
        }

        if (_filterStatusItem is not null)
        {
            _filterStatusItem.Header = _protection.FilterSummary;
        }

        // Review #25: once the service runs / the filter is on, the action items read as state.
        var daemonRunning = _protection.Daemon == DaemonState.Running;
        var filterRunning = _protection.Filter is { IsRunning: true };
        foreach (var item in _installItems)
        {
            item.Header = MenuHeaders.Install(daemonRunning);
            item.IsEnabled = !daemonRunning;
        }

        foreach (var item in _activateItems)
        {
            item.Header = MenuHeaders.Activate(filterRunning);
            item.IsEnabled = !filterRunning;
        }
    }

    /// <summary>Menu wording for the two setup actions (pure; unit-tested).</summary>
    public static class MenuHeaders
    {
        public static string Install(bool daemonRunning) =>
            daemonRunning ? "Service: running" : "Install Background Service…";

        public static string Activate(bool filterRunning) =>
            filterRunning ? "Filter: on" : "Turn On Network Filter…";
    }

    /// <summary>The application menu next to the Apple menu. Avalonia appends Hide/Quit itself.</summary>
    private void CreateApplicationMenu(IClassicDesktopStyleApplicationLifetime desktop)
    {
        try
        {
            var menu = new NativeMenu();
            var about = new NativeMenuItem("About LockTier");
            about.Click += (_, _) => ShowAbout();
            menu.Add(about);
            menu.Add(new NativeMenuItemSeparator());
            var install = new NativeMenuItem(MenuHeaders.Install(false));
            install.Click += (_, _) => InstallDaemon();
            menu.Add(install);
            _installItems.Add(install);
            var filter = new NativeMenuItem(MenuHeaders.Activate(false));
            filter.Click += (_, _) => ActivateFilter();
            menu.Add(filter);
            _activateItems.Add(filter);
            NativeMenu.SetMenu(this, menu);
            _ = desktop;
        }
#pragma warning disable CA1031 // A missing native menu must not prevent the window from opening.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            StartupLog.Write("menu", exception);
        }
    }

    private void CreateTrayIcon(IClassicDesktopStyleApplicationLifetime desktop)
    {
        try
        {
            var visualState = _shell?.DefenseVisualState ?? 0;
            var iconUri = visualState switch
            {
                2 => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-tray-active.png"),
                1 => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-tray-partial.png"),
                _ => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-tray-inactive.png"),
            };
            using var iconStream = AssetLoader.Open(iconUri);
            var icon = new WindowIcon(iconStream);
            var tray = new TrayIcon
            {
                Icon = icon,
                ToolTipText = visualState switch
                {
                    2 => "LockTier — All Defenses Active",
                    1 => "LockTier — Partial / Degraded Protection",
                    _ => "LockTier — All Defenses Off",
                },
                IsVisible = true,
            };

            var menu = new NativeMenu();
            var quickRingItem = new NativeMenuItem("Quick Status Ring (Nano)");
            quickRingItem.Click += (_, _) => ToggleTrayFlyout();

            var openItem = new NativeMenuItem("Open LockTier");
            openItem.Click += (_, _) => ShowWindow();

            var viewMenu = new NativeMenu();
            var nanoModeItem = new NativeMenuItem("Nano Mode");
            nanoModeItem.Click += (_, _) => { _shell?.SwitchToNanoModeCommand.Execute(null); ShowWindow(); };
            var miniModeItem = new NativeMenuItem("Mini Mode");
            miniModeItem.Click += (_, _) => { _shell?.SwitchToMiniModeCommand.Execute(null); ShowWindow(); };
            var simpleModeItem = new NativeMenuItem("Simple Mode");
            simpleModeItem.Click += (_, _) => { _shell?.SwitchToSimpleModeCommand.Execute(null); ShowWindow(); };
            var advancedModeItem = new NativeMenuItem("Advanced Mode");
            advancedModeItem.Click += (_, _) => { _shell?.SwitchToAdvancedModeCommand.Execute(null); ShowWindow(); };
            viewMenu.Add(nanoModeItem);
            viewMenu.Add(miniModeItem);
            viewMenu.Add(simpleModeItem);
            viewMenu.Add(advancedModeItem);
            var viewItem = new NativeMenuItem("View Mode") { Menu = viewMenu };

            _daemonStatusItem = new NativeMenuItem("Background service: checking…") { IsEnabled = false };
            _filterStatusItem = new NativeMenuItem("Network filter: checking…") { IsEnabled = false };
            var installItem = new NativeMenuItem(MenuHeaders.Install(false));
            installItem.Click += (_, _) => InstallDaemon();
            _installItems.Add(installItem);
            var filterItem = new NativeMenuItem(MenuHeaders.Activate(false));
            filterItem.Click += (_, _) => ActivateFilter();
            _activateItems.Add(filterItem);

            var notificationsItem = new NativeMenuItem("Show problem notifications")
            {
                ToggleType = MenuItemToggleType.CheckBox,
                IsChecked = NotificationSettingsStore.Enabled,
            };
            notificationsItem.Click += (_, _) =>
            {
                var next = !NotificationSettingsStore.Enabled;
                notificationsItem.IsChecked = next;
                NotificationSettingsStore.SetEnabled(next);
            };
            _notificationsItem = notificationsItem;

            var aboutItem = new NativeMenuItem("About LockTier");
            aboutItem.Click += (_, _) => ShowAbout();

            var exitItem = new NativeMenuItem("Quit LockTier");
            exitItem.Click += (_, _) =>
            {
                _allowExit = true;
                desktop.Shutdown();
            };

            menu.Add(quickRingItem);
            menu.Add(openItem);
            menu.Add(new NativeMenuItemSeparator());
            menu.Add(viewItem);
            menu.Add(new NativeMenuItemSeparator());
            menu.Add(_daemonStatusItem);
            menu.Add(_filterStatusItem);
            menu.Add(installItem);
            menu.Add(filterItem);
            menu.Add(new NativeMenuItemSeparator());
            menu.Add(notificationsItem);
            menu.Add(aboutItem);
            menu.Add(new NativeMenuItemSeparator());
            menu.Add(exitItem);
            tray.Menu = menu;
            tray.Clicked += (_, _) => ToggleTrayFlyout();

            TrayIcon.SetIcons(this, new TrayIcons { tray });
            _tray = tray;
            _window?.ForceSyncWindowAndTrayIcon();
        }
#pragma warning disable CA1031 // A missing menu-bar icon must not prevent the monitor from opening.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            _tray = null;
            StartupLog.Write("tray", exception);
        }
    }

    private void Cleanup()
    {
        _exiting = true;
        NotificationSettingsStore.Changed -= OnNotificationSettingsChanged;
        if (_protection is not null)
        {
            _protection.Changed -= OnProtectionChanged;
        }
        if (_shell is not null)
        {
            _shell.PropertyChanged -= OnShellPropertyChanged;
        }
        _cancellation.Cancel();
        _singleInstance?.Dispose();
        _singleInstance = null;

        _trayFlyout?.CloseForShutdown();
        _trayFlyout = null;

        if (_tray is not null)
        {
            _tray.IsVisible = false;
            TrayIcon.SetIcons(this, null);
            _tray.Dispose();
            _tray = null;
        }

        _shell?.Dispose();
        _storageMaintenance?.Dispose();
        _storageMaintenance = null;
        _cancellation.Dispose();
    }
}
