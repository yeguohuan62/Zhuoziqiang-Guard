using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;
using ZhuoziqiangGuard.Models;

namespace ZhuoziqiangGuard.Services;

// Read-only inventory collector. No remediation or automatic privilege escalation.
public sealed class ReadOnlyScanner
{
    public Task<IReadOnlyList<ScanFinding>> ScanAsync(CancellationToken token = default) =>
        Task.Run(async () =>
        {
            var findings = new List<ScanFinding>();
            CollectProcesses(findings, token);
            await CollectTcpConnectionsAsync(findings, token);
            CollectRunKeys(findings, token);
            await CollectServicesAsync(findings, token);
            await CollectScheduledTasksAsync(findings, token);
            return (IReadOnlyList<ScanFinding>)findings;
        }, token);

    private static void CollectProcesses(List<ScanFinding> output, CancellationToken token)
    {
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var process in Process.GetProcesses())
        {
            token.ThrowIfCancellationRequested();
            using (process)
            {
                var pid = SafePid(process);
                var name = SafeProcessName(process);
                var path = SafeProcessPath(process);
                var evidence = "路径不可用；可能受权限或进程退出影响。";

                if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
                {
                    evidence = seenPaths.Add(path)
                        ? GetFileEvidence(path)
                        : "该映像路径已在本次扫描中计算过文件证据。";
                }

                output.Add(new ScanFinding("进程", $"{name} (PID {pid})",
                    $"路径：{path}\n{evidence}", "信息", pid));
            }
        }
    }

    private const long MaxHashFileSizeBytes = 128L * 1024 * 1024;

    private static string GetFileEvidence(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.Length > MaxHashFileSizeBytes)
                return $"文件大小 {info.Length:N0} 字节，超过本原型单文件哈希上限（128 MiB），已跳过哈希。";

            using var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var hash = Convert.ToHexString(SHA256.HashData(stream));
            var signature = AuthenticodeVerifier.GetStatus(path);
            return $"SHA-256：{hash}\n{signature}";
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or
                                   System.Security.SecurityException or CryptographicException)
        {
            return $"文件证据读取受限：{ex.Message}";
        }
    }

    private static async Task CollectTcpConnectionsAsync(List<ScanFinding> output, CancellationToken token)
    {
        // Fixed, non-interactive PowerShell query; no user input is interpolated into the command.
        const string script = "$ErrorActionPreference='Stop'; Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | ConvertTo-Json -Compress";
        var powershell = await RunFixedWindowsToolAsync(
            Path.Combine("WindowsPowerShell", "v1.0", "powershell.exe"),
            new[] { "-NoProfile", "-NonInteractive", "-Command", script }, token);

        if (powershell.ExitCode == 0 && !string.IsNullOrWhiteSpace(powershell.StandardOutput))
        {
            try
            {
                using var document = JsonDocument.Parse(powershell.StandardOutput);
                var root = document.RootElement;
                var rows = root.ValueKind == JsonValueKind.Array
                    ? root.EnumerateArray().ToArray()
                    : new[] { root };

                foreach (var row in rows)
                {
                    token.ThrowIfCancellationRequested();
                    var localAddress = ReadJsonText(row, "LocalAddress");
                    var localPort = ReadJsonText(row, "LocalPort");
                    var remoteAddress = ReadJsonText(row, "RemoteAddress");
                    var remotePort = ReadJsonText(row, "RemotePort");
                    var state = ReadJsonText(row, "State");
                    var pidText = ReadJsonText(row, "OwningProcess");
                    int? pid = int.TryParse(pidText, out var parsedPid) ? parsedPid : null;

                    output.Add(new ScanFinding(
                        "TCP 连接",
                        $"{localAddress}:{localPort} → {remoteAddress}:{remotePort}",
                        $"状态：{state}；所属进程 PID：{pid?.ToString() ?? "未知"}。连接与进程的关联仅作为调查线索，不据此判定恶意。",
                        "信息",
                        pid));
                }
                return;
            }
            catch (JsonException ex)
            {
                output.Add(new ScanFinding("TCP 连接", "连接归属解析失败",
                    $"PowerShell 返回数据无法解析：{ex.Message}；将回退到不含 PID 的连接清单。", "提示"));
            }
        }
        else
        {
            output.Add(new ScanFinding("TCP 连接", "无法读取连接所属进程",
                string.IsNullOrWhiteSpace(powershell.StandardError)
                    ? "Get-NetTCPConnection 不可用或未返回数据；将回退到不含 PID 的连接清单。"
                    : $"{powershell.StandardError.Trim()}；将回退到不含 PID 的连接清单。",
                "提示"));
        }

        try
        {
            foreach (var connection in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections())
            {
                token.ThrowIfCancellationRequested();
                output.Add(new ScanFinding(
                    "TCP 连接",
                    $"{connection.LocalEndPoint} → {connection.RemoteEndPoint}",
                    $"状态：{connection.State}；所属进程 PID：未知（回退采集）。",
                    "信息"));
            }
        }
        catch (Exception ex) when (ex is NetworkInformationException or PlatformNotSupportedException)
        {
            output.Add(new ScanFinding("TCP 连接", "无法读取连接表", ex.Message, "提示"));
        }
    }

    private static string ReadJsonText(JsonElement element, string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var value) ||
            value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            return "未知";
        return value.ValueKind == JsonValueKind.String ? value.GetString() ?? "未知" : value.ToString();
    }

    private static void CollectRunKeys(List<ScanFinding> output, CancellationToken token)
    {
        var locations = new[]
        {
            (RegistryHive.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHive.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (RegistryHive.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHive.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (RegistryHive.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")
        };

        foreach (var (hive, subKey) in locations)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
                using var key = baseKey.OpenSubKey(subKey, writable: false);
                if (key is null) continue;

                foreach (var valueName in key.GetValueNames())
                {
                    token.ThrowIfCancellationRequested();
                    var value = key.GetValue(valueName)?.ToString() ?? "(空值)";
                    output.Add(new ScanFinding("启动项", $"{hive}\\{subKey}\\{valueName}", value, "待审查"));
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or
                                       System.Security.SecurityException or IOException)
            {
                output.Add(new ScanFinding("启动项", $"{hive}\\{subKey}", $"读取受限：{ex.Message}", "提示"));
            }
        }
    }

    private static async Task CollectServicesAsync(List<ScanFinding> output, CancellationToken token)
    {
        var result = await RunFixedWindowsToolAsync("sc.exe", new[] { "queryex", "state=", "all" }, token);
        if (result.ExitCode != 0)
        {
            output.Add(new ScanFinding("服务", "无法读取服务列表",
                string.IsNullOrWhiteSpace(result.StandardError) ? result.StandardOutput : result.StandardError, "提示"));
            return;
        }

        string? serviceName = null;
        string state = "状态未知";
        string servicePid = "PID 未知";

        void FlushService()
        {
            if (serviceName is null) return;
            output.Add(new ScanFinding("服务", serviceName,
                $"{state}；{servicePid}。仅采集服务状态与进程 ID，不修改服务配置。", "信息"));
        }

        foreach (var line in result.StandardOutput.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
        {
            token.ThrowIfCancellationRequested();
            var trimmed = line.Trim();
            if (trimmed.StartsWith("SERVICE_NAME:", StringComparison.OrdinalIgnoreCase))
            {
                FlushService();
                serviceName = trimmed["SERVICE_NAME:".Length..].Trim();
                state = "状态未知";
                servicePid = "PID 未知";
            }
            else if (serviceName is not null && trimmed.StartsWith("STATE", StringComparison.OrdinalIgnoreCase))
                state = trimmed;
            else if (serviceName is not null && trimmed.StartsWith("PID", StringComparison.OrdinalIgnoreCase))
                servicePid = trimmed;
        }
        FlushService();
    }

    private static async Task CollectScheduledTasksAsync(List<ScanFinding> output, CancellationToken token)
    {
        var result = await RunFixedWindowsToolAsync("schtasks.exe", new[] { "/query", "/fo", "CSV", "/nh" }, token);
        if (result.ExitCode != 0)
        {
            output.Add(new ScanFinding("计划任务", "无法读取计划任务列表",
                string.IsNullOrWhiteSpace(result.StandardError) ? result.StandardOutput : result.StandardError, "提示"));
            return;
        }

        foreach (var line in result.StandardOutput.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
        {
            token.ThrowIfCancellationRequested();
            output.Add(new ScanFinding("计划任务", "计划任务记录", line.Trim(), "待审查"));
        }
    }

    private static async Task<(int ExitCode, string StandardOutput, string StandardError)> RunFixedWindowsToolAsync(
        string fileName, IEnumerable<string> arguments, CancellationToken token)
    {
        var systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var trustedSystemTool = Path.Combine(systemDirectory, fileName);
        var start = new ProcessStartInfo
        {
            FileName = trustedSystemTool,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var arg in arguments) start.ArgumentList.Add(arg);

        using var process = new Process { StartInfo = start };
        try
        {
            if (!process.Start()) return (-1, "", "无法启动系统盘点工具。");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));
            var stdoutTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            return (process.ExitCode, await stdoutTask, await stderrTask);
        }
        catch (OperationCanceledException)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
            if (token.IsCancellationRequested) throw;
            return (-1, "", "读取超时，已停止盘点命令。");
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return (-1, "", ex.Message);
        }
    }

    private static string SafeProcessName(Process p)
    {
        try { return p.ProcessName; }
        catch { return "未知进程"; }
    }

    private static int SafePid(Process p)
    {
        try { return p.Id; }
        catch { return -1; }
    }

    private static string SafeProcessPath(Process p)
    {
        try { return p.MainModule?.FileName ?? ""; }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or
                                   InvalidOperationException or NotSupportedException)
        { return ""; }
    }
}
