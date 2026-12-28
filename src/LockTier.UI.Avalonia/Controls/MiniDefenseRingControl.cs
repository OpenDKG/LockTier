// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Data;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;

namespace LockTier.UI.Avalonia.Controls;

/// <summary>
/// Immutable descriptor for one of the 6 shield arcs in <see cref="MiniDefenseRingControl"/>.
/// </summary>
public sealed record MiniRingSegment(
    string Id,
    string Label,
    string ModeText,
    string Tone,
    bool IsActive);

/// <summary>
/// Interactive 6-segment radial defense cockpit ring for Mini Mode.
/// Uses pure <see cref="DrawingContext"/> rendering with zero hardcoded hex colors
/// and adapts automatically across all 10 LockTier themes.
/// </summary>
public sealed class MiniDefenseRingControl : Control
{
    private static readonly FontFamily SovereignSerifFont =
        new("avares://LockTier.UI.Avalonia/Assets/Fonts#Cormorant Garamond");

    private static readonly FontFamily SovereignSansFont =
        new("avares://LockTier.UI.Avalonia/Assets/Fonts#Inter");

    private static readonly FontFamily DefaultUiFont =
        new("Segoe UI Variable Display, Segoe UI, Inter, Noto Sans");

    private static readonly MiniRingSegment[] DefaultSegments =
    [
        new("agent", "Agent", "AUDIT", "warn", false),
        new("guard", "Guard", "AUDIT", "warn", false),
        new("neural", "Neural", "OFF", "idle", false),
        new("firewall", "Firewall", "OFF", "idle", false),
        new("privacy", "Privacy", "OFF", "idle", false),
        new("device", "Device", "OFF", "idle", false),
    ];

    private string? _hoveredShieldId;
    private bool _hoveredCenter;

    public static readonly StyledProperty<IReadOnlyList<MiniRingSegment>?> SegmentsProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, IReadOnlyList<MiniRingSegment>?>(nameof(Segments));

    public static readonly StyledProperty<string?> SelectedShieldIdProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, string?>(
            nameof(SelectedShieldId),
            defaultBindingMode: BindingMode.TwoWay);

    public static readonly StyledProperty<int> ActiveCountProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, int>(nameof(ActiveCount));

    public static readonly StyledProperty<int> TotalCountProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, int>(nameof(TotalCount), 6);

    public static readonly StyledProperty<int> TotalBlockedProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, int>(nameof(TotalBlocked));

    public static readonly StyledProperty<double> ActivityPulseRatioProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, double>(nameof(ActivityPulseRatio), 0.25);

    public static readonly StyledProperty<int> IssueCountProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, int>(nameof(IssueCount), 0);

    public static readonly StyledProperty<bool> HasCriticalIssueProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, bool>(nameof(HasCriticalIssue), false);

    public static readonly StyledProperty<bool> IsCompactProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, bool>(nameof(IsCompact), false);

    public static readonly StyledProperty<IBrush?> SuccessBrushProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, IBrush?>(nameof(SuccessBrush));

    public static readonly StyledProperty<IBrush?> WarningBrushProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, IBrush?>(nameof(WarningBrush));

    public static readonly StyledProperty<IBrush?> CriticalBrushProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, IBrush?>(nameof(CriticalBrush));

    public static readonly StyledProperty<IBrush?> AccentBrushProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, IBrush?>(nameof(AccentBrush));

    public static readonly StyledProperty<IBrush?> BorderBrushProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, IBrush?>(nameof(BorderBrush));

    public static readonly StyledProperty<IBrush?> BorderStrongBrushProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, IBrush?>(nameof(BorderStrongBrush));

    public static readonly StyledProperty<IBrush?> SurfaceAltBrushProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, IBrush?>(nameof(SurfaceAltBrush));

    public static readonly StyledProperty<IBrush?> TextPrimaryBrushProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, IBrush?>(nameof(TextPrimaryBrush));

    public static readonly StyledProperty<IBrush?> TextMutedBrushProperty =
        AvaloniaProperty.Register<MiniDefenseRingControl, IBrush?>(nameof(TextMutedBrush));

    static MiniDefenseRingControl()
    {
        AffectsRender<MiniDefenseRingControl>(
            SegmentsProperty,
            SelectedShieldIdProperty,
            ActiveCountProperty,
            TotalCountProperty,
            TotalBlockedProperty,
            ActivityPulseRatioProperty,
            IssueCountProperty,
            HasCriticalIssueProperty,
            IsCompactProperty,
            SuccessBrushProperty,
            WarningBrushProperty,
            CriticalBrushProperty,
            AccentBrushProperty,
            BorderBrushProperty,
            BorderStrongBrushProperty,
            SurfaceAltBrushProperty,
            TextPrimaryBrushProperty,
            TextMutedBrushProperty);
    }

    public IReadOnlyList<MiniRingSegment>? Segments
    {
        get => GetValue(SegmentsProperty);
        set => SetValue(SegmentsProperty, value);
    }

    public string? SelectedShieldId
    {
        get => GetValue(SelectedShieldIdProperty);
        set => SetValue(SelectedShieldIdProperty, value);
    }

    public int ActiveCount
    {
        get => GetValue(ActiveCountProperty);
        set => SetValue(ActiveCountProperty, value);
    }

    public int TotalCount
    {
        get => GetValue(TotalCountProperty);
        set => SetValue(TotalCountProperty, value);
    }

    public int TotalBlocked
    {
        get => GetValue(TotalBlockedProperty);
        set => SetValue(TotalBlockedProperty, value);
    }

    public double ActivityPulseRatio
    {
        get => GetValue(ActivityPulseRatioProperty);
        set => SetValue(ActivityPulseRatioProperty, value);
    }

    public int IssueCount
    {
        get => GetValue(IssueCountProperty);
        set => SetValue(IssueCountProperty, value);
    }

    public bool HasCriticalIssue
    {
        get => GetValue(HasCriticalIssueProperty);
        set => SetValue(HasCriticalIssueProperty, value);
    }

    public bool IsCompact
    {
        get => GetValue(IsCompactProperty);
        set => SetValue(IsCompactProperty, value);
    }

    public IBrush? SuccessBrush
    {
        get => GetValue(SuccessBrushProperty);
        set => SetValue(SuccessBrushProperty, value);
    }

    public IBrush? WarningBrush
    {
        get => GetValue(WarningBrushProperty);
        set => SetValue(WarningBrushProperty, value);
    }

    public IBrush? CriticalBrush
    {
        get => GetValue(CriticalBrushProperty);
        set => SetValue(CriticalBrushProperty, value);
    }

    public IBrush? AccentBrush
    {
        get => GetValue(AccentBrushProperty);
        set => SetValue(AccentBrushProperty, value);
    }

    public IBrush? BorderBrush
    {
        get => GetValue(BorderBrushProperty);
        set => SetValue(BorderBrushProperty, value);
    }

    public IBrush? BorderStrongBrush
    {
        get => GetValue(BorderStrongBrushProperty);
        set => SetValue(BorderStrongBrushProperty, value);
    }

    public IBrush? SurfaceAltBrush
    {
        get => GetValue(SurfaceAltBrushProperty);
        set => SetValue(SurfaceAltBrushProperty, value);
    }

    public IBrush? TextPrimaryBrush
    {
        get => GetValue(TextPrimaryBrushProperty);
        set => SetValue(TextPrimaryBrushProperty, value);
    }

    public IBrush? TextMutedBrush
    {
        get => GetValue(TextMutedBrushProperty);
        set => SetValue(TextMutedBrushProperty, value);
    }

    public MiniDefenseRingControl()
    {
        ActualThemeVariantChanged += OnAppThemeVariantChanged;
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (Application.Current is { } app)
        {
            app.ActualThemeVariantChanged += OnAppThemeVariantChanged;
        }
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        if (Application.Current is { } app)
        {
            app.ActualThemeVariantChanged -= OnAppThemeVariantChanged;
        }

        base.OnDetachedFromVisualTree(e);
    }

    private void OnAppThemeVariantChanged(object? sender, EventArgs e) => InvalidateVisual();

    private ThemeVariant ActiveThemeVariant =>
        ActualThemeVariant ?? Application.Current?.ActualThemeVariant ?? ThemeVariant.Dark;

    internal bool IsSovereignTheme
    {
        get
        {
            var variant = ActiveThemeVariant;
            return variant.Equals(LockTierThemeVariants.SovereignPlatinum)
                || variant.Equals(LockTierThemeVariants.SovereignLight);
        }
    }

    internal bool IsGlassTheme
    {
        get
        {
            var variant = ActiveThemeVariant;
            return variant.Equals(LockTierThemeVariants.GlassDark)
                || variant.Equals(LockTierThemeVariants.GlassLight);
        }
    }

    private static readonly Lazy<Cursor> HandCursor = new(() => new Cursor(StandardCursorType.Hand));

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var point = e.GetPosition(this);
        var (hitShield, hitCenter) = HitTestInternal(point, Bounds.Size);

        if (!string.Equals(_hoveredShieldId, hitShield, StringComparison.OrdinalIgnoreCase)
            || _hoveredCenter != hitCenter)
        {
            _hoveredShieldId = hitShield;
            _hoveredCenter = hitCenter;
            Cursor = hitShield is not null || (hitCenter && SelectedShieldId is not null)
                ? HandCursor.Value
                : Cursor.Default;
            InvalidateVisual();
        }
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (_hoveredShieldId is not null || _hoveredCenter)
        {
            _hoveredShieldId = null;
            _hoveredCenter = false;
            Cursor = Cursor.Default;
            InvalidateVisual();
        }
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        var point = e.GetPosition(this);
        ApplyClickAt(point, Bounds.Size);
        e.Handled = true;
    }

    /// <summary>
    /// Hit-tests a point against the 6 shield arcs (returns shield ID, or <c>null</c> for center/outside).
    /// </summary>
    internal string? HitTestSegment(Point point, Size? overrideSize = null) =>
        HitTestInternal(point, overrideSize ?? Bounds.Size).ShieldId;

    /// <summary>
    /// Applies click selection logic at <paramref name="point"/> (selects arc, or toggles back to null).
    /// </summary>
    internal void ApplyClickAt(Point point, Size? overrideSize = null)
    {
        var (hitShield, hitCenter) = HitTestInternal(point, overrideSize ?? Bounds.Size);
        if (hitShield is not null)
        {
            SelectedShieldId = string.Equals(SelectedShieldId, hitShield, StringComparison.OrdinalIgnoreCase)
                ? null
                : hitShield;
        }
        else if (hitCenter)
        {
            SelectedShieldId = null;
        }
    }

    private (string? ShieldId, bool IsCenter) HitTestInternal(Point point, Size size)
    {
        var w = size.Width;
        var h = size.Height;
        if (w <= 40 || h <= 40)
        {
            return (null, false);
        }

        var cx = w / 2.0;
        var cy = h / 2.0;
        var outerRadius = ComputeOuterRadius(w, h, IsCompact);
        var innerRadius = Math.Max(18.0, outerRadius - (IsCompact ? 12.0 : 14.0));

        var dx = point.X - cx;
        var dy = point.Y - cy;
        var dist = Math.Sqrt(dx * dx + dy * dy);

        if (dist < innerRadius - 4.0)
        {
            return (null, true);
        }

        if (dist > outerRadius + 24.0)
        {
            return (null, false);
        }

        var segments = GetEffectiveSegments();
        if (segments.Count == 0)
        {
            return (null, false);
        }

        // 0 degrees at 12 o'clock, increasing clockwise
        var angleDeg = (Math.Atan2(dy, dx) * 180.0 / Math.PI + 90.0 + 360.0) % 360.0;
        var step = 360.0 / segments.Count;
        var index = Math.Clamp((int)(angleDeg / step), 0, segments.Count - 1);
        return (segments[index].Id, false);
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);

        var w = Bounds.Width;
        var h = Bounds.Height;
        if (w < 80 || h < 80)
        {
            return;
        }

        var cx = w / 2.0;
        var cy = h / 2.0;
        var center = new Point(cx, cy);
        var isCompact = IsCompact;
        var outerRadius = ComputeOuterRadius(w, h, isCompact);
        var innerRadius = Math.Max(20.0, outerRadius - (isCompact ? 13.0 : 15.0));

        var successBrush = ResolveBrush(SuccessBrush, "LockTier.Success", Brushes.MediumSeaGreen);
        var warningBrush = ResolveBrush(WarningBrush, "LockTier.Warning", Brushes.Goldenrod);
        var criticalBrush = ResolveBrush(CriticalBrush, "LockTier.Critical", Brushes.IndianRed);
        var accentBrush = ResolveBrush(AccentBrush, "LockTier.Accent", Brushes.SteelBlue);
        var borderBrush = ResolveBrush(BorderBrush, "LockTier.Border", Brushes.DimGray);
        var borderStrongBrush = ResolveBrush(BorderStrongBrush, "LockTier.BorderStrong", Brushes.Gray);
        var surfaceAltBrush = ResolveBrush(SurfaceAltBrush, "LockTier.SurfaceAlt", Brushes.Transparent);
        var textPrimaryBrush = ResolveBrush(TextPrimaryBrush, "LockTier.TextPrimary", Brushes.White);
        var textMutedBrush = ResolveBrush(TextMutedBrush, "LockTier.TextMuted", Brushes.Gray);

        var isSovereign = IsSovereignTheme;
        var isGlass = IsGlassTheme;
        var lineCap = isSovereign ? PenLineCap.Flat : PenLineCap.Round;

        // Subtle center well
        context.DrawEllipse(surfaceAltBrush, new Pen(borderBrush, 1.0), center, innerRadius - 4.0, innerRadius - 4.0);

        // Sovereign Platinum / Sovereign Light architectural clock-style ticks around outer perimeter
        if (isSovereign)
        {
            var tickPen = new Pen(borderStrongBrush, 1.0);
            var tickInner = outerRadius + 7.5;
            var tickOuter = outerRadius + 11.5;
            for (var i = 0; i < 12; i++)
            {
                var rad = (i * 30.0 - 90.0) * Math.PI / 180.0;
                var cos = Math.Cos(rad);
                var sin = Math.Sin(rad);
                var len = i % 2 == 0 ? tickOuter : tickOuter - 1.5;
                context.DrawLine(
                    tickPen,
                    new Point(cx + cos * tickInner, cy + sin * tickInner),
                    new Point(cx + cos * len, cy + sin * len));
            }
        }

        // Thin inner activity ring (track + active sweep)
        context.DrawEllipse(null, new Pen(borderBrush, 2.0), center, innerRadius, innerRadius);
        var clampedPulse = Math.Clamp(ActivityPulseRatio, 0.0, 1.0);
        if (clampedPulse > 0.01)
        {
            var pulseSweep = Math.Min(359.0, 360.0 * clampedPulse);
            var pulseGeom = BuildArcGeometry(center, innerRadius, -90.0, pulseSweep);
            context.DrawGeometry(null, new Pen(accentBrush, 2.2, lineCap: lineCap), pulseGeom);
        }

        // 6 Shield segments
        var segments = GetEffectiveSegments();
        var segCount = segments.Count;
        var stepDeg = 360.0 / Math.Max(1, segCount);
        var gapDeg = isSovereign ? 5.0 : 8.0;
        var sweepDeg = Math.Max(8.0, stepDeg - gapDeg);

        var labelFont = new Typeface(
            isSovereign ? SovereignSansFont : DefaultUiFont,
            FontStyle.Normal,
            FontWeight.SemiBold);

        MiniRingSegment? selectedSeg = null;
        for (var i = 0; i < segCount; i++)
        {
            var seg = segments[i];
            var startDeg = -90.0 + i * stepDeg + gapDeg / 2.0;
            var isSelected = string.Equals(SelectedShieldId, seg.Id, StringComparison.OrdinalIgnoreCase);
            var isHovered = string.Equals(_hoveredShieldId, seg.Id, StringComparison.OrdinalIgnoreCase);
            if (isSelected)
            {
                selectedSeg = seg;
            }

            var hasSelection = !string.IsNullOrEmpty(SelectedShieldId);
            var segBrush = ResolveSegmentBrush(seg.Tone, successBrush, warningBrush, criticalBrush, borderStrongBrush);
            var strokeWidth = isSelected ? 12.0 : isHovered ? 10.5 : 8.0;

            var arcGeometry = BuildArcGeometry(center, outerRadius, startDeg, sweepDeg);

            // Base track behind each segment
            context.DrawGeometry(null, new Pen(borderBrush, 8.0, lineCap: lineCap), arcGeometry);

            // Glass themes: subtle double translucent underlay stroke behind active/selected arcs (zero blur)
            if (isGlass && (seg.IsActive || isSelected || isHovered))
            {
                using (context.PushOpacity(isSelected ? 0.30 : 0.20))
                {
                    context.DrawGeometry(null, new Pen(segBrush, strokeWidth + 5.0, lineCap: PenLineCap.Round), arcGeometry);
                }
            }

            var segmentOpacity = hasSelection && !isSelected && !isHovered ? 0.38 : 1.0;
            using (context.PushOpacity(segmentOpacity))
            {
                context.DrawGeometry(null, new Pen(segBrush, strokeWidth, lineCap: lineCap), arcGeometry);
            }

            // Outer short label positioned at arc midpoint
            var midRad = (startDeg + sweepDeg / 2.0) * Math.PI / 180.0;
            var labelRadius = outerRadius + (isCompact ? 14.0 : isSovereign ? 21.0 : 18.0);
            var lx = cx + Math.Cos(midRad) * labelRadius;
            var ly = cy + Math.Sin(midRad) * labelRadius;

            var labelBrush = isSelected || isHovered ? textPrimaryBrush : textMutedBrush;
            var labelFontSize = isCompact
                ? (isSelected || isHovered ? 9.2 : 8.5)
                : (isSelected || isHovered ? 10.0 : 9.2);
            var labelFt = new FormattedText(
                seg.Label,
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                labelFont,
                labelFontSize,
                labelBrush);

            // Shift horizontal alignment by side of circle so labels never overlap the colored arcs
            var cos = Math.Cos(midRad);
            var sideInset = isCompact ? 1.0 : 4.0;
            var drawX = cos > 0.25
                ? lx - sideInset
                : cos < -0.25
                    ? lx - labelFt.Width + sideInset
                    : lx - labelFt.Width / 2.0;
            var drawY = ly - labelFt.Height / 2.0;
            drawX = Math.Clamp(drawX, 2.0, Math.Max(2.0, w - labelFt.Width - 2.0));
            drawY = Math.Clamp(drawY, 1.0, Math.Max(1.0, h - labelFt.Height - 1.0));
            context.DrawText(labelFt, new Point(drawX, drawY));
        }

        // Center readout
        var primaryFace = new Typeface(
            isSovereign ? SovereignSerifFont : DefaultUiFont,
            FontStyle.Normal,
            isSovereign ? FontWeight.Medium : FontWeight.SemiBold);

        var secondaryFace = new Typeface(
            isSovereign ? SovereignSansFont : DefaultUiFont,
            FontStyle.Normal,
            FontWeight.SemiBold);

        var captionFace = new Typeface(
            isSovereign ? SovereignSansFont : DefaultUiFont,
            FontStyle.Normal,
            FontWeight.Normal);

        if (selectedSeg is null)
        {
            var primaryText = $"{ActiveCount}/{Math.Max(1, TotalCount)}";
            var primarySize = isCompact
                ? (isSovereign ? 20.0 : 17.5)
                : (isSovereign ? 24.0 : 20.0);
            var primaryFt = new FormattedText(
                primaryText,
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                primaryFace,
                primarySize,
                textPrimaryBrush);

            var (statusLabel, statusTone) = ResolveCenterStatus(
                ActiveCount,
                TotalCount,
                segments,
                IssueCount,
                HasCriticalIssue);
            var statusBrush = ResolveSegmentBrush(statusTone, successBrush, warningBrush, criticalBrush, textMutedBrush);

            var subFt = new FormattedText(
                statusLabel,
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                secondaryFace,
                isCompact ? 8.0 : 8.5,
                statusBrush);

            var blockedFt = new FormattedText(
                $"{TotalBlocked.ToString("N0", CultureInfo.InvariantCulture)} blocked",
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                captionFace,
                isCompact ? 8.5 : 9.5,
                textMutedBrush);

            var totalH = primaryFt.Height + subFt.Height + blockedFt.Height - 2.0;
            var startY = cy - totalH / 2.0;
            context.DrawText(primaryFt, new Point(cx - primaryFt.Width / 2.0, startY));
            context.DrawText(subFt, new Point(cx - subFt.Width / 2.0, startY + primaryFt.Height - 2.0));
            context.DrawText(blockedFt, new Point(cx - blockedFt.Width / 2.0, startY + primaryFt.Height + subFt.Height));
        }
        else
        {
            var segBrush = ResolveSegmentBrush(selectedSeg.Tone, successBrush, warningBrush, criticalBrush, textMutedBrush);
            var titleFt = new FormattedText(
                selectedSeg.Label,
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                primaryFace,
                isSovereign ? 19.0 : 15.5,
                textPrimaryBrush);

            var modeFt = new FormattedText(
                selectedSeg.ModeText.ToUpperInvariant(),
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                secondaryFace,
                9.5,
                segBrush);

            var hintFt = new FormattedText(
                "tap center: all",
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                captionFace,
                8.5,
                textMutedBrush);

            var totalH = titleFt.Height + modeFt.Height + hintFt.Height + 1.0;
            var startY = cy - totalH / 2.0;
            context.DrawText(titleFt, new Point(cx - titleFt.Width / 2.0, startY));
            context.DrawText(modeFt, new Point(cx - modeFt.Width / 2.0, startY + titleFt.Height));
            context.DrawText(hintFt, new Point(cx - hintFt.Width / 2.0, startY + titleFt.Height + modeFt.Height + 1.0));
        }
    }

    private IReadOnlyList<MiniRingSegment> GetEffectiveSegments() =>
        Segments is { Count: > 0 } segs ? segs : DefaultSegments;

    /// <summary>
    /// Resolves the center status label and tone with strict priority so active issues are never
    /// masked by a green "PROTECTED" state:
    /// 1. PAUSED (0 active) -> fail
    /// 2. ISSUE / N ISSUES (any fail segment, critical issue, or issueCount > 0) -> fail or warn
    /// 3. PARTIAL (activeCount &lt; totalCount) -> warn
    /// 4. PROTECTED -> ok
    /// </summary>
    public static (string Label, string Tone) ResolveCenterStatus(
        int activeCount,
        int totalCount,
        IReadOnlyList<MiniRingSegment>? segments,
        int issueCount,
        bool hasCriticalIssue)
    {
        if (activeCount <= 0)
        {
            return ("PAUSED", "fail");
        }

        var hasFailSegment = false;
        if (segments is not null)
        {
            for (var i = 0; i < segments.Count; i++)
            {
                if (string.Equals(segments[i].Tone, "fail", StringComparison.OrdinalIgnoreCase))
                {
                    hasFailSegment = true;
                    break;
                }
            }
        }

        if (hasFailSegment || hasCriticalIssue || issueCount > 0)
        {
            var label = issueCount > 1
                ? $"{issueCount.ToString(CultureInfo.InvariantCulture)} ISSUES"
                : "ISSUE";
            var tone = hasFailSegment || hasCriticalIssue ? "fail" : "warn";
            return (label, tone);
        }

        var totalSafe = Math.Max(1, totalCount);
        if (activeCount < totalSafe)
        {
            return ("PARTIAL", "warn");
        }

        return ("PROTECTED", "ok");
    }

    internal static double ComputeOuterRadius(double width, double height, bool isCompact = false)
    {
        var horizontalLabelPad = isCompact ? 42.0 : 50.0;
        var verticalLabelPad = isCompact ? 30.0 : 34.0;
        var maxByWidth = Math.Min(width * 0.34, Math.Max(24.0, width / 2.0 - horizontalLabelPad));
        var maxByHeight = Math.Min(height * 0.37, Math.Max(24.0, height / 2.0 - verticalLabelPad));
        return Math.Max(26.0, Math.Min(maxByWidth, maxByHeight));
    }

    private static IBrush ResolveSegmentBrush(
        string tone,
        IBrush success,
        IBrush warning,
        IBrush critical,
        IBrush idle) =>
        tone.ToLowerInvariant() switch
        {
            "ok" => success,
            "warn" => warning,
            "fail" => critical,
            _ => idle,
        };

    private IBrush ResolveBrush(IBrush? boundBrush, string resourceKey, IBrush fallback)
    {
        if (boundBrush is not null)
        {
            return boundBrush;
        }

        if (this.TryFindResource(resourceKey, ActiveThemeVariant, out var localValue) && localValue is IBrush localBrush)
        {
            return localBrush;
        }

        if (Application.Current?.TryFindResource(resourceKey, ActiveThemeVariant, out var appValue) == true &&
            appValue is IBrush appBrush)
        {
            return appBrush;
        }

        return fallback;
    }

    private static StreamGeometry BuildArcGeometry(Point center, double radius, double startAngleDeg, double sweepAngleDeg)
    {
        var geometry = new StreamGeometry();
        using var ctx = geometry.Open();

        var startRad = startAngleDeg * Math.PI / 180.0;
        var endRad = (startAngleDeg + sweepAngleDeg) * Math.PI / 180.0;

        var startPt = new Point(
            center.X + Math.Cos(startRad) * radius,
            center.Y + Math.Sin(startRad) * radius);
        var endPt = new Point(
            center.X + Math.Cos(endRad) * radius,
            center.Y + Math.Sin(endRad) * radius);

        ctx.BeginFigure(startPt, isFilled: false);
        ctx.ArcTo(
            endPt,
            new Size(radius, radius),
            rotationAngle: 0.0,
            isLargeArc: sweepAngleDeg > 180.0,
            sweepDirection: SweepDirection.Clockwise);
        ctx.EndFigure(isClosed: false);

        return geometry;
    }
}
