using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;
using ZhuoziqiangGuard.Models;

namespace ZhuoziqiangGuard.Services;

/// <summary>
/// Read-only inventory collector. It deliberately performs no remediation.
/// It never starts a process other than fixed Windows inventory utilities
/// (schtasks.exe and sc.exe) with fixed arguments.
/// </summary>
public sealed class ReadOnlyScanner
{
    public Task<IReadOnlyList<ScanFinding>> ScanAsync(CancellationToken token = default) =>
        Task.Run(async () =>
        {
            var findings = new List<ScanFinding>();
            CollectProcesses(findings, token);
            CollectTcpConnections(findings, token);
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
                    if (seenPaths.Add(path))
                        evidence = GetFileEvidence(path);
                    else
                        evidence = "该映像路径已在本次扫描中计算过文件证据。";
                }

                output.Add(new ScanFinding(
                    "进程",
                    $"{name} (PID {pid})",
                    $"路径：{path}\n{evidence}",
                    "信息",
                    pid));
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
            string signature;
            try
            {
                var cert = X509Certificate.CreateFromSignedFile(path);
                using var cert2 = new X509Certificate2(cert);
                signature = $"签名证书：{cert2.GetNameInfo(X509NameType.SimpleName, false)}";
            }
            catch (CryptographicException)
            {
                signature = "未检测到可读取的 Authenticode 签名（不代表恶意）。";
            }
            catch (IOException)
            {
                signature = "签名状态无法读取。";
            }

            return $"SHA-256：{hash}\n{signature}";
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or
                                   System.Security.SecurityException or CryptographicException)
        {
            return $"文件证据读取受限：{ex.Message}";
        }
    }

    private static void CollectTcpConnections(List<ScanFinding> output, CancellationToken token)
    {
        try
        {
            foreach (var c in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections())
            {
                token.ThrowIfCancellationRequested();
                output.Add(new ScanFinding(
                    "TCP 连接",
                    $"{c.LocalEndPoint} → {c.RemoteEndPoint}",
                    $"状态：{c.State}；仅记录连接事实，不据此判定恶意。",
                    "信息"));
            }
        }
        catch (Exception ex) when (ex is NetworkInformationException or PlatformNotSupportedException)
        {
            output.Add(new ScanFinding("TCP 连接", "无法读取连接表", ex.Message, "提示"));
        }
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
                    output.Add(new ScanFinding(
                        "启动项",
                        $"{hive}\\{subKey}\\{valueName}",
                        value,
                        "待审查"));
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
            output.Add(new ScanFinding(
                "服务",
                serviceName,
                $"{state}；{servicePid}。仅采集服务状态与进程 ID，不修改服务配置。",
                "信息"));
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
            {
                state = trimmed;
            }
            else if (serviceName is not null && trimmed.StartsWith("PID", StringComparison.OrdinalIgnoreCase))
            {
                servicePid = trimmed;
            }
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
            // CSV output is retained as raw task evidence to avoid lossy parsing
            // of localized task names and quoted commas in command paths.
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
