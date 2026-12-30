// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform;

namespace LockTier.UI.Avalonia;

public enum TrayClickOutcome
{
    ShowFlyout,
    HideFlyout,
    SuppressBounce,
    OpenMainWindow,
}

/// <summary>
/// Reusable borderless topmost tray popover showing the compact Nano defense ring,
/// quick status bar, Pause/Resume all toggle, and "Open LockTier" launcher.
/// </summary>
public partial class TrayNanoFlyoutWindow : Window
{
    public const int DefaultDeactivateDebounceMs = 300;
    public const int DefaultDoubleClickMs = 450;

    private readonly ShellViewModel? _shell;
    private readonly Action? _openMainWindow;
    private DateTimeOffset _lastDeactivatedUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _lastTrayClickUtc = DateTimeOffset.MinValue;
    private bool _allowClose;

    public TrayNanoFlyoutWindow()
    {
        InitializeComponent();
        Deactivated += OnFlyoutDeactivated;
        Closing += OnFlyoutClosing;
        AddHandler(KeyDownEvent, OnFlyoutKeyDown, RoutingStrategies.Tunnel, handledEventsToo: false);
    }

    public TrayNanoFlyoutWindow(ShellViewModel shell, Action openMainWindow)
        : this()
    {
        _shell = shell ?? throw new ArgumentNullException(nameof(shell));
        _openMainWindow = openMainWindow ?? throw new ArgumentNullException(nameof(openMainWindow));
        DataContext = _shell.NanoHome;
    }

    /// <summary>
    /// Pure helper preventing the Windows tray double-bounce: clicking the tray icon while the
    /// flyout is open first triggers <see cref="Window.Deactivated"/> (hiding the flyout) and
    /// immediately delivers <c>TrayIcon.Clicked</c>. Suppressing re-open for 300 ms keeps a
    /// slow second click a clean toggle-closed instead of flashing back open.
    /// </summary>
    public static bool ShouldSuppressToggleAfterDeactivate(
        DateTimeOffset lastDeactivatedUtc,
        DateTimeOffset nowUtc,
        int debounceMs = DefaultDeactivateDebounceMs)
    {
        if (lastDeactivatedUtc == DateTimeOffset.MinValue)
        {
            return false;
        }

        var elapsed = nowUtc - lastDeactivatedUtc;
        return elapsed >= TimeSpan.Zero && elapsed < TimeSpan.FromMilliseconds(Math.Max(0, debounceMs));
    }

    /// <summary>
    /// Classifies a tray icon left-click into single-click flyout toggle vs fast double-click
    /// (<c>&lt;= 450 ms</c>) that closes the flyout and opens the main LockTier window.
    /// </summary>
    public static TrayClickOutcome ClassifyTrayClick(
        bool isVisible,
        DateTimeOffset lastTrayClickUtc,
        DateTimeOffset lastDeactivatedUtc,
        DateTimeOffset nowUtc,
        int doubleClickMs = DefaultDoubleClickMs,
        int deactivateDebounceMs = DefaultDeactivateDebounceMs)
    {
        if (lastTrayClickUtc != DateTimeOffset.MinValue)
        {
            var sinceLastClick = nowUtc - lastTrayClickUtc;
            if (sinceLastClick >= TimeSpan.Zero && sinceLastClick <= TimeSpan.FromMilliseconds(Math.Max(0, doubleClickMs)))
            {
                return TrayClickOutcome.OpenMainWindow;
            }
        }

        if (isVisible)
        {
            return TrayClickOutcome.HideFlyout;
        }

        if (ShouldSuppressToggleAfterDeactivate(lastDeactivatedUtc, nowUtc, deactivateDebounceMs))
        {
            return TrayClickOutcome.SuppressBounce;
        }

        return TrayClickOutcome.ShowFlyout;
    }

    public void ToggleFromTrayClick()
    {
        var now = DateTimeOffset.UtcNow;
        var outcome = ClassifyTrayClick(IsVisible, _lastTrayClickUtc, _lastDeactivatedUtc, now);
        switch (outcome)
        {
            case TrayClickOutcome.OpenMainWindow:
                _lastTrayClickUtc = DateTimeOffset.MinValue;
                HideFlyout();
                _openMainWindow?.Invoke();
                return;

            case TrayClickOutcome.HideFlyout:
                _lastTrayClickUtc = now;
                HideFlyout();
                return;

            case TrayClickOutcome.SuppressBounce:
                _lastTrayClickUtc = now;
                return;

            case TrayClickOutcome.ShowFlyout:
                _lastTrayClickUtc = now;
                ShowFlyout();
                return;
        }
    }

    public void ShowFlyout()
    {
        LockTierAlertService.DismissPendingOnWindowShown();
        PositionNearTray();
        _shell?.SetTrayFlyoutVisible(true);
        Show();
        Activate();
    }

    public void HideFlyout()
    {
        if (IsVisible)
        {
            Hide();
        }

        _shell?.SetTrayFlyoutVisible(false);
    }

    public void CloseForShutdown()
    {
        _allowClose = true;
        _shell?.SetTrayFlyoutVisible(false);
        Close();
    }

    private void PositionNearTray()
    {
        try
        {
            var screen = ResolveTargetScreen();
            if (screen is null)
            {
                return;
            }

            // Before first Show(), RenderScaling can still be 1.0 even on 150%/200% displays; prefer screen.Scaling.
            var scaling = screen.Scaling > 0 ? screen.Scaling : RenderScaling;
            if (!double.IsFinite(scaling) || scaling <= 0)
            {
                scaling = 1.0;
            }

            var pixelWidth = (int)Math.Ceiling(Width * scaling);
            var pixelHeight = (int)Math.Ceiling(Height * scaling);
            var edge = TrayFlyoutPositioner.DetectAnchorEdge(screen.Bounds, screen.WorkingArea);
            Position = TrayFlyoutPositioner.ComputePosition(
                screen.WorkingArea,
                new PixelSize(pixelWidth, pixelHeight),
                scaling,
                edge);
        }
        catch (InvalidOperationException)
        {
            // Headless test host or unavailable screen bounds.
        }
    }

    private Screen? ResolveTargetScreen()
    {
        if (Screens is null)
        {
            return null;
        }

        if (TryGetCursorPixelPoint(out var cursorPoint))
        {
            var cursorScreen = Screens.ScreenFromPoint(cursorPoint);
            if (cursorScreen is not null)
            {
                return cursorScreen;
            }
        }

        return Screens.ScreenFromWindow(this) ?? Screens.Primary;
    }

    private static bool TryGetCursorPixelPoint(out PixelPoint point)
    {
        if (OperatingSystem.IsWindows() && GetCursorPos(out var nativePoint))
        {
            point = new PixelPoint(nativePoint.X, nativePoint.Y);
            return true;
        }

        point = default;
        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint
    {
        public int X;
        public int Y;
    }

    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out NativePoint lpPoint);

    private void OnFlyoutDeactivated(object? sender, EventArgs e)
    {
        _lastDeactivatedUtc = DateTimeOffset.UtcNow;
        HideFlyout();
    }

    private void OnFlyoutClosing(object? sender, WindowClosingEventArgs e)
    {
        if (_allowClose)
        {
            return;
        }

        e.Cancel = true;
        HideFlyout();
    }

    private void OnFlyoutKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            HideFlyout();
            e.Handled = true;
        }
    }

    private void OnOpenLockTierClicked(object? sender, RoutedEventArgs e)
    {
        HideFlyout();
        _openMainWindow?.Invoke();
    }
}
