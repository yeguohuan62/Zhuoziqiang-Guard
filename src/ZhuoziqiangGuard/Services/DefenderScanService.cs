using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Security.Principal;
using ZhuoziqiangGuard.Models;

namespace ZhuoziqiangGuard.Services;

public sealed record DefenderScanResult(
    bool Success,
    string Summary,
    IReadOnlyList<ScanFinding> Findings);

/// <summary>
/// Uses the Microsoft Defender engine for actual on-demand scans.
/// Remediation remains under Defender's configured protection policy.
/// This service never deletes files or disables security controls itself.
/// </summary>
public sealed class DefenderScanService
{
    private static readonly TimeSpan ScanTimeout = TimeSpan.FromHours(6);

    public async Task<DefenderScanResult> RunQuickScanAsync(CancellationToken token = default) =>
        await RunScanAsync(null, token);

    public async Task<DefenderScanResult> RunCustomScanAsync(string filePath, CancellationToken token = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return new DefenderScanResult(false, "所选文件不存在或无法访问。", Array.Empty<ScanFinding>());
        return await RunScanAsync(Path.GetFullPath(filePath), token);
    }

    private static async Task<DefenderScanResult> RunScanAsync(string? targetPath, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows())
            return new DefenderScanResult(false, "Microsoft Defender 扫描仅支持 Windows。", Array.Empty<ScanFinding>());

        if (!IsRunningElevated())
            return new DefenderScanResult(false,
                "Microsoft Defender 命令行扫描需要管理员权限。请退出卓子强卫士，右键程序选择“以管理员身份运行”，再重新扫描。当前没有执行扫描，也没有对文件作任何处理。",
                Array.Empty<ScanFinding>());

        var scannerPath = FindMpCmdRun();
        if (scannerPath is null)
            return new DefenderScanResult(false,
                "未找到 Microsoft Defender 扫描引擎。请确认 Windows 安全中心/Defender 已安装并启用。",
                Array.Empty<ScanFinding>());

        var startedUtc = DateTimeOffset.UtcNow;
        var start = new ProcessStartInfo
        {
            FileName = scannerPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.ArgumentList.Add("-Scan");
        start.ArgumentList.Add("-ScanType");
        start.ArgumentList.Add(targetPath is null ? "1" : "3");
        if (targetPath is not null)
        {
            start.ArgumentList.Add("-File");
            start.ArgumentList.Add(targetPath);
        }

        using var process = new Process { StartInfo = start };
        try
        {
            if (!process.Start())
                return new DefenderScanResult(false, "无法启动 Microsoft Defender 扫描引擎。", Array.Empty<ScanFinding>());

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(ScanTimeout);
            var stdoutTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            var stdout = await stdoutTask;
            var stderr = await stderrTask;

            if (process.ExitCode != 0)
            {
                var detections = await ReadRecentThreatDetectionsAsync(startedUtc, token);
                var detail = string.IsNullOrWhiteSpace(stdout) ? stderr : stdout;
                if (process.ExitCode == 2)
                {
                    var items = detections.ToList();
                    items.Add(new ScanFinding(
                        "Defender 扫描状态",
                        targetPath is null ? "快速扫描需要处理" : Path.GetFileName(targetPath),
                        "Microsoft 文档定义退出代码 2 可能表示检测到恶意软件但未完成修复、需要用户操作，或扫描发生错误。请检查下方威胁记录和 Windows 安全中心保护历史。引擎输出：" + TrimOutput(detail),
                        "需要处理"));
                    return new DefenderScanResult(false,
                        "Defender 扫描返回需要处理/扫描错误状态（退出代码 2）；不能将本次结果显示为安全。",
                        items);
                }

                return new DefenderScanResult(false,
                    "Microsoft Defender 扫描未成功完成（退出代码 " + process.ExitCode + "）。" + TrimOutput(detail),
                    detections);
            }

            var findings = await ReadRecentThreatDetectionsAsync(startedUtc, token);
            if (findings.Count == 0)
            {
                findings = new[]
                {
                    new ScanFinding("Defender 扫描", targetPath is null ? "快速扫描已完成" : Path.GetFileName(targetPath),
                        "Microsoft Defender 扫描命令已正常结束；未读取到本次扫描开始后新增的威胁记录。这不构成设备绝对安全的保证。",
                        "未发现新增记录")
                };
            }

            return new DefenderScanResult(true,
                findings.Any(x => x.Category == "Defender 威胁检测")
                    ? "Microsoft Defender 扫描已完成，并读取到威胁检测记录。请查看处理状态及 Windows 安全中心保护历史。"
                    : "Microsoft Defender 扫描已完成，未读取到本次扫描开始后新增的威胁记录。",
                findings);
        }
        catch (OperationCanceledException)
        {
            if (token.IsCancellationRequested)
            {
                await TryCancelDefenderScanAsync(scannerPath);
                throw;
            }

            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
            return new DefenderScanResult(false, "Microsoft Defender 扫描超过 6 小时；已请求停止扫描。", Array.Empty<ScanFinding>());
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            return new DefenderScanResult(false, $"无法执行 Microsoft Defender 扫描：{ex.Message}", Array.Empty<ScanFinding>());
        }
    }



    private static async Task TryCancelDefenderScanAsync(string scannerPath)
    {
        try
        {
            var start = new ProcessStartInfo
            {
                FileName = scannerPath,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            start.ArgumentList.Add("-Scan");
            start.ArgumentList.Add("-Cancel");
            using var cancelProcess = Process.Start(start);
            if (cancelProcess is null) return;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            try
            {
                await cancelProcess.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException)
            {
                try { if (!cancelProcess.HasExited) cancelProcess.Kill(entireProcessTree: true); } catch { }
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            // Cancellation is best-effort; never hide the original cancellation result.
        }
    }

    private static bool IsRunningElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            return false;
        }
    }

    private static string? FindMpCmdRun()
    {
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var platformRoot = Path.Combine(programData, "Microsoft", "Windows Defender", "Platform");
        try
        {
            if (Directory.Exists(platformRoot))
            {
                var candidates = Directory.GetDirectories(platformRoot)
                    .Select(x => Path.Combine(x, "MpCmdRun.exe"))
                    .Where(File.Exists)
                    .OrderByDescending(File.GetLastWriteTimeUtc)
                    .ToArray();
                if (candidates.Length > 0) return candidates[0];
            }
        }
        catch (UnauthorizedAccessException) { }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var fallback = Path.Combine(programFiles, "Windows Defender", "MpCmdRun.exe");
        return File.Exists(fallback) ? fallback : null;
    }

    private static async Task<IReadOnlyList<ScanFinding>> ReadRecentThreatDetectionsAsync(
        DateTimeOffset startedUtc, CancellationToken token)
    {
        var systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var powershellPath = Path.Combine(systemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(powershellPath)) return Array.Empty<ScanFinding>();

        // Include new detections, status changes during this scan, and any still-active/failed remediation.
        const string script = "$ErrorActionPreference='Stop'; $since=[DateTimeOffset]::Parse($env:ZQG_SCAN_START_UTC).LocalDateTime; Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $since -or $_.LastThreatStatusChangeTime -ge $since -or $_.ThreatStatusID -in @(1,102,103,105,107) } | Select-Object ThreatID,ThreatStatusID,ThreatStatusErrorCode,ActionSuccess,InitialDetectionTime,LastThreatStatusChangeTime,RemediationTime,CleaningActionID,AdditionalActionsBitMask,Resources | ConvertTo-Json -Compress -Depth 4";
        var start = new ProcessStartInfo
        {
            FileName = powershellPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.ArgumentList.Add("-NoProfile");
        start.ArgumentList.Add("-NonInteractive");
        start.ArgumentList.Add("-Command");
        start.ArgumentList.Add(script);
        start.Environment["ZQG_SCAN_START_UTC"] = startedUtc.ToString("O");

        using var process = new Process { StartInfo = start };
        try
        {
            if (!process.Start()) return Array.Empty<ScanFinding>();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            var stdoutTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            var stdout = await stdoutTask;
            _ = await stderrTask;
            if (process.ExitCode != 0 || string.IsNullOrWhiteSpace(stdout)) return Array.Empty<ScanFinding>();

            using var document = JsonDocument.Parse(stdout);
            var root = document.RootElement;
            var entries = root.ValueKind == JsonValueKind.Array
                ? root.EnumerateArray().ToArray()
                : new[] { root };
            var findings = new List<ScanFinding>();
            foreach (var entry in entries)
            {
                token.ThrowIfCancellationRequested();
                var threatId = GetText(entry, "ThreatID");
                var statusId = GetText(entry, "ThreatStatusID");
                var statusError = GetText(entry, "ThreatStatusErrorCode");
                var actionSuccess = GetText(entry, "ActionSuccess");
                var detectedAt = GetText(entry, "InitialDetectionTime");
                var changedAt = GetText(entry, "LastThreatStatusChangeTime");
                var remediationAt = GetText(entry, "RemediationTime");
                var additionalActions = GetText(entry, "AdditionalActionsBitMask");
                var cleaningAction = GetText(entry, "CleaningActionID");
                var resources = GetText(entry, "Resources");
                var assessment = DefenderThreatStatusMapper.Assess(statusId, actionSuccess);
                findings.Add(new ScanFinding(
                    "Defender 威胁检测",
                    $"Threat ID: {threatId} — {assessment.Label}",
                    $"状态：{assessment.Label}（代码 {statusId}）；状态错误码：{statusError}；检测时间：{detectedAt}；状态变更：{changedAt}；处置时间：{remediationAt}；清理动作：{cleaningAction}；额外操作位掩码：{additionalActions}；资源：{resources}。{assessment.Guidance}",
                    assessment.Severity));
            }
            return findings;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or
                                   IOException or JsonException or OperationCanceledException)
        {
            if (token.IsCancellationRequested) throw;
            return Array.Empty<ScanFinding>();
        }
    }

    private static string GetText(JsonElement element, string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var value) ||
            value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            return "未知";
        if (value.ValueKind == JsonValueKind.Array)
            return string.Join("; ", value.EnumerateArray().Select(x => x.ToString()));
        return value.ToString();
    }

    private static string TrimOutput(string value)
    {
        var trimmed = value.Trim();
        return trimmed.Length <= 1200 ? trimmed : trimmed[..1200] + "…";
    }
}
