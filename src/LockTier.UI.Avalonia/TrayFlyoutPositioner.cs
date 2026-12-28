// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Anchor edge used by <see cref="TrayFlyoutPositioner"/> to place the tray Nano popover near the
/// system tray / menu bar across Windows, macOS, and Linux desktops.
/// </summary>
public enum TrayAnchorEdge
{
    BottomRight,
    TopRight,
    BottomLeft,
    TopLeft,
    Bottom,
    Top,
    Left,
    Right,
}

/// <summary>
/// Pure DPI-aware screen positioner for <see cref="TrayNanoFlyoutWindow"/>.
/// Guarantees the flyout stays strictly inside the monitor's <see cref="PixelRect"/> working area.
/// </summary>
public static class TrayFlyoutPositioner
{
    /// <summary>
    /// Infers the taskbar/panel anchor edge from the screen's full bounds and working area.
    /// Falls back to <see cref="TrayAnchorEdge.TopRight"/> on macOS and
    /// <see cref="TrayAnchorEdge.BottomRight"/> on Windows/Linux.
    /// </summary>
    public static TrayAnchorEdge DetectAnchorEdge(PixelRect screenBounds, PixelRect workArea)
    {
        if (OperatingSystem.IsMacOS())
        {
            return TrayAnchorEdge.TopRight;
        }

        var topInset = workArea.Y - screenBounds.Y;
        var bottomInset = screenBounds.Bottom - workArea.Bottom;
        var leftInset = workArea.X - screenBounds.X;
        var rightInset = screenBounds.Right - workArea.Right;

        if (topInset > 0 && topInset >= bottomInset && topInset >= leftInset && topInset >= rightInset)
        {
            return TrayAnchorEdge.TopRight;
        }

        if (leftInset > 0 && leftInset >= bottomInset && leftInset >= rightInset)
        {
            return TrayAnchorEdge.Left;
        }

        if (rightInset > 0 && rightInset > bottomInset)
        {
            return TrayAnchorEdge.Right;
        }

        return TrayAnchorEdge.BottomRight;
    }

    /// <summary>
    /// Computes the top-left pixel coordinates for the tray flyout window, clamped safely inside
    /// <paramref name="workArea"/> with a DPI-scaled edge margin.
    /// </summary>
    public static PixelPoint ComputePosition(
        PixelRect workArea,
        PixelSize windowPixelSize,
        double scaling,
        TrayAnchorEdge edge,
        PixelPoint? cursorPosition = null)
    {
        var effectiveScaling = double.IsFinite(scaling) && scaling > 0 ? scaling : 1.0;
        var margin = (int)Math.Round(8.0 * effectiveScaling);
        var w = Math.Max(1, windowPixelSize.Width);
        var h = Math.Max(1, windowPixelSize.Height);

        int rawX;
        int rawY;

        switch (edge)
        {
            case TrayAnchorEdge.TopRight:
                rawX = workArea.Right - w - margin;
                rawY = workArea.Y + margin;
                break;

            case TrayAnchorEdge.TopLeft:
                rawX = workArea.X + margin;
                rawY = workArea.Y + margin;
                break;

            case TrayAnchorEdge.BottomLeft:
                rawX = workArea.X + margin;
                rawY = workArea.Bottom - h - margin;
                break;

            case TrayAnchorEdge.Top:
                rawX = cursorPosition.HasValue
                    ? cursorPosition.Value.X - w / 2
                    : workArea.Right - w - margin;
                rawY = workArea.Y + margin;
                break;

            case TrayAnchorEdge.Bottom:
                rawX = cursorPosition.HasValue
                    ? cursorPosition.Value.X - w / 2
                    : workArea.Right - w - margin;
                rawY = workArea.Bottom - h - margin;
                break;

            case TrayAnchorEdge.Left:
                rawX = workArea.X + margin;
                rawY = cursorPosition.HasValue
                    ? cursorPosition.Value.Y - h / 2
                    : workArea.Bottom - h - margin;
                break;

            case TrayAnchorEdge.Right:
                rawX = workArea.Right - w - margin;
                rawY = cursorPosition.HasValue
                    ? cursorPosition.Value.Y - h / 2
                    : workArea.Bottom - h - margin;
                break;

            case TrayAnchorEdge.BottomRight:
            default:
                rawX = workArea.Right - w - margin;
                rawY = workArea.Bottom - h - margin;
                break;
        }

        var maxX = Math.Max(workArea.X, workArea.Right - w);
        var maxY = Math.Max(workArea.Y, workArea.Bottom - h);

        return new PixelPoint(
            Math.Clamp(rawX, workArea.X, maxX),
            Math.Clamp(rawY, workArea.Y, maxY));
    }
}
