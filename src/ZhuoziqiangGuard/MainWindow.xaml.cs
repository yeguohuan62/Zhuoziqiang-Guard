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
            Disclaimer = "Findings are review prompts, not a malware verdict. No remediation was performed.",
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
