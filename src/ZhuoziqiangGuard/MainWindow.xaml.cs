using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using System.Windows;
using ZhuoziqiangGuard.Models;
using ZhuoziqiangGuard.Services;

namespace ZhuoziqiangGuard;

public partial class MainWindow : Window
{
    private readonly ReadOnlyScanner _scanner = new();
    private readonly TriageRules _triageRules = new();
    private readonly DefenderScanService _defenderScanner = new();
    private readonly ObservableCollection<ScanFinding> _findings = new();
    private CancellationTokenSource? _scanCts;

    public MainWindow()
    {
        InitializeComponent();
        FindingsGrid.ItemsSource = _findings;
    }

    private async void ScanButton_Click(object sender, RoutedEventArgs e)
    {
        if (_scanCts is not null)
        {
            _scanCts.Cancel();
            return;
        }

        _scanCts = new CancellationTokenSource();
        ScanButton.Content = "取消检查";
        ScanProgress.Visibility = Visibility.Visible;
        ScanProgress.IsIndeterminate = true;
        StatusText.Text = "正在读取本机进程、TCP 连接和常见启动项…";
        _findings.Clear();

        try
        {
            var results = await _scanner.ScanAsync(_scanCts.Token);
            foreach (var item in results) _findings.Add(item);

            var reviewItems = await Task.Run(() => _triageRules.Evaluate(results), _scanCts.Token);
            foreach (var item in reviewItems) _findings.Add(item);

            StatusText.Text = $"检查完成：采集 {_findings.Count - reviewItems.Count} 条信息，产生 {reviewItems.Count} 条人工复核提示。提示不等于恶意判定。";
            ExportButton.IsEnabled = _findings.Count > 0;
        }
        catch (OperationCanceledException)
        {
            StatusText.Text = "检查已取消。";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"检查遇到错误：{ex.Message}";
        }
        finally
        {
            _scanCts.Dispose();
            _scanCts = null;
            ScanButton.Content = "开始检查";
            ScanProgress.IsIndeterminate = false;
            ScanProgress.Visibility = Visibility.Collapsed;
        }
    }


    private async void DefenderQuickScanButton_Click(object sender, RoutedEventArgs e)
    {
        await RunDefenderScanAsync(targetPath: null);
    }

    private async void DefenderFileScanButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "选择要使用 Microsoft Defender 扫描的文件",
            CheckFileExists = true,
            Multiselect = false
        };
        if (dialog.ShowDialog(this) != true) return;
        await RunDefenderScanAsync(dialog.FileName);
    }

    private async Task RunDefenderScanAsync(string? targetPath)
    {
        SetScanControlsEnabled(false);
        StatusText.Text = targetPath is null
            ? "正在调用 Microsoft Defender 执行快速扫描…扫描可能需要一些时间。"
            : $"正在调用 Microsoft Defender 扫描：{Path.GetFileName(targetPath)}…";
        ScanProgress.Visibility = Visibility.Visible;
        ScanProgress.IsIndeterminate = true;

        try
        {
            var result = targetPath is null
                ? await _defenderScanner.RunQuickScanAsync()
                : await _defenderScanner.RunCustomScanAsync(targetPath);

            foreach (var item in result.Findings) _findings.Add(item);
            ExportButton.IsEnabled = _findings.Count > 0;
            StatusText.Text = result.Summary;

            if (!result.Success)
            {
                MessageBox.Show(result.Summary, "Microsoft Defender 扫描",
                    MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            else if (result.Findings.Any(x => x.Category == "Defender 威胁检测"))
            {
                MessageBox.Show(
                    "Defender 返回了威胁检测记录。请检查结果中的处理状态，并打开 Windows 安全中心的“保护历史记录”确认是否已隔离或清除。卓子强卫士不会自行删除系统文件。",
                    "发现威胁记录", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            else
            {
                MessageBox.Show(
                    "Microsoft Defender 已完成扫描，但没有读取到本次扫描后新增的威胁记录。这不代表设备绝对安全。",
                    "扫描完成", MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }
        catch (OperationCanceledException)
        {
            StatusText.Text = "Defender 扫描已取消。";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Defender 扫描失败：{ex.Message}";
        }
        finally
        {
            ScanProgress.IsIndeterminate = false;
            ScanProgress.Visibility = Visibility.Collapsed;
            SetScanControlsEnabled(true);
        }
    }

    private void SetScanControlsEnabled(bool enabled)
    {
        ScanButton.IsEnabled = enabled;
        DefenderQuickScanButton.IsEnabled = enabled;
        DefenderFileScanButton.IsEnabled = enabled;
    }

    private void ExportButton_Click(object sender, RoutedEventArgs e)
    {
        if (_findings.Count == 0)
        {
            MessageBox.Show("当前没有可导出的扫描结果。", "卓子强卫士",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var dialog = new SaveFileDialog
        {
            Title = "导出安全检查报告",
            Filter = "JSON 报告 (*.json)|*.json",
            DefaultExt = ".json",
            AddExtension = true,
            FileName = $"ZhuoziqiangGuard-report-{DateTime.Now:yyyyMMdd-HHmmss}.json"
        };

        if (dialog.ShowDialog(this) != true) return;

        var report = new
        {
            Product = "卓子强卫士",
            ReportVersion = "1.0",
            GeneratedAtUtc = DateTime.UtcNow,
            ScanMode = "Read-only inventory and conservative triage",
            Disclaimer = "System inventory findings are review prompts. Microsoft Defender scan findings and remediation status are reported from Defender; no independent deletion or remediation is performed by this application.",
            Findings = _findings.Select(x => new
            {
                x.Category,
                x.Name,
                x.Details,
                x.Severity,
                x.ProcessId
            }).ToArray()
        };

        try
        {
            var options = new JsonSerializerOptions { WriteIndented = true };
            var json = JsonSerializer.Serialize(report, options);
            File.WriteAllText(dialog.FileName, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            MessageBox.Show("报告已导出。请注意其中可能包含本机进程路径和网络端点等设备信息，分享前请先检查。",
                "卓子强卫士", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show($"报告导出失败：{ex.Message}", "卓子强卫士",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}
