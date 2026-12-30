// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace LockTier.UI.Avalonia.Views;

public partial class DeepScannerView : UserControl
{
    public DeepScannerView()
    {
        InitializeComponent();
        SizeChanged += OnViewSizeChanged;
        if (this.FindControl<Grid>("DeepScannerRootGrid") is { } rootGrid)
        {
            rootGrid.AddHandler(DragDrop.DragOverEvent, OnDragOver);
            rootGrid.AddHandler(DragDrop.DropEvent, OnFilesDropped);
        }
    }

    private void OnViewSizeChanged(object? sender, SizeChangedEventArgs e)
    {
        var grid = this.FindControl<Grid>("MasterDetailGrid");
        var findings = this.FindControl<Border>("FindingsPane");
        var inspector = this.FindControl<Border>("InspectorPane");
        if (grid is null || findings is null || inspector is null)
        {
            return;
        }

        if (e.NewSize.Width < 1040)
        {
            grid.ColumnDefinitions = new ColumnDefinitions("*");
            grid.RowDefinitions = new RowDefinitions("*,12,1.1*");
            Grid.SetColumn(findings, 0);
            Grid.SetRow(findings, 0);
            Grid.SetColumn(inspector, 0);
            Grid.SetRow(inspector, 2);
        }
        else
        {
            grid.ColumnDefinitions = new ColumnDefinitions("*,14,390");
            grid.RowDefinitions = new RowDefinitions("*");
            Grid.SetColumn(findings, 0);
            Grid.SetRow(findings, 0);
            Grid.SetColumn(inspector, 2);
            Grid.SetRow(inspector, 0);
        }
    }

    private static void OnDragOver(object? sender, DragEventArgs e)
    {
        var hasFiles = e.DataTransfer.Contains(DataFormat.File);
        e.DragEffects = hasFiles ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private async void OnScanFileClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not DeepScannerPageViewModel vm) return;
        try
        {
            var topLevel = TopLevel.GetTopLevel(this);
            if (topLevel?.StorageProvider is null) return;
            var picked = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Select file for Deep Scan",
                AllowMultiple = false,
            });
            var path = picked.Count > 0 ? picked[0].TryGetLocalPath() : null;
            if (!string.IsNullOrWhiteSpace(path))
            {
                await vm.ScanSingleFileAsync(path);
            }
        }
        catch (Exception ex)
        {
            vm.ReportUiError(ex.Message);
        }
        finally
        {
        }
    }

    private async void OnScanFolderClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not DeepScannerPageViewModel vm) return;
        try
        {
            var topLevel = TopLevel.GetTopLevel(this);
            if (topLevel?.StorageProvider is null) return;
            var picked = await topLevel.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = "Select folder for Deep Scan",
                AllowMultiple = false,
            });
            var path = picked.Count > 0 ? picked[0].TryGetLocalPath() : null;
            if (!string.IsNullOrWhiteSpace(path))
            {
                await vm.ScanFolderAsync(path);
            }
        }
        catch (Exception ex)
        {
            vm.ReportUiError(ex.Message);
        }
        finally
        {
        }
    }

    private async void OnScanDepsClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not DeepScannerPageViewModel vm) return;
        try
        {
            var topLevel = TopLevel.GetTopLevel(this);
            if (topLevel?.StorageProvider is null) return;
            var picked = await topLevel.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = "Select project folder for OSV.dev dependency scan",
                AllowMultiple = false,
            });
            var path = picked.Count > 0 ? picked[0].TryGetLocalPath() : null;
            if (!string.IsNullOrWhiteSpace(path))
            {
                await vm.ScanProjectDependenciesAsync(path);
            }
        }
        catch (Exception ex)
        {
            vm.ReportUiError(ex.Message);
        }
        finally
        {
        }
    }

    private async void OnFilesDropped(object? sender, DragEventArgs e)
    {
        if (DataContext is not DeepScannerPageViewModel vm) return;
        try
        {
            var files = e.DataTransfer.TryGetFiles();
            if (files is null) return;
            var paths = files
                .Select(f => f.TryGetLocalPath())
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Cast<string>()
                .ToList();
            if (paths.Count > 0)
            {
                e.Handled = true;
                await vm.HandleDroppedPathsAsync(paths);
            }
        }
        catch (Exception ex)
        {
            vm.ReportUiError(ex.Message);
        }
        finally
        {
        }
    }
}
