using ZhuoziqiangGuard.Models;

namespace ZhuoziqiangGuard.Services;

/// <summary>
/// Conservative triage rules. These produce review prompts only:
/// they do not label a file as malware and never perform remediation.
/// </summary>
public sealed class TriageRules
{
    private static readonly string[] CommonUserWritableSegments =
    {
        @"\AppData\Local\Temp\",
        @"\AppData\Roaming\",
        @"\Downloads\",
        @"\Desktop\",
        @"\Users\Public\"
    };

    private static readonly string[] RemoteAdminNames =
    {
        "anydesk", "teamviewer", "rustdesk", "screenconnect",
        "connectwisecontrol", "splashtop", "dwservice", "supremo",
        "atera", "meshagent", "remotepc", "ultraviewer"
    };

    public IReadOnlyList<ScanFinding> Evaluate(IEnumerable<ScanFinding> inventory)
    {
        var findings = new List<ScanFinding>();
        foreach (var item in inventory)
        {
            if (item.Category == "进程")
                EvaluateProcess(item, findings);
            else if (item.Category == "启动项")
                EvaluatePersistence(item, findings);
        }
        return findings;
    }

    private static void EvaluateProcess(ScanFinding item, List<ScanFinding> output)
    {
        var path = ExtractPath(item.Details);
        if (string.IsNullOrWhiteSpace(path)) return;

        if (CommonUserWritableSegments.Any(segment =>
                path.Contains(segment, StringComparison.OrdinalIgnoreCase)))
        {
            output.Add(new ScanFinding(
                "需要复核",
                item.Name,
                $"进程映像位于用户可写目录：{path}。这可能是正常软件安装位置，也可能被滥用；请核对发布者、安装来源和用途。",
                "复核",
                item.ProcessId));
        }

        var processName = item.Name.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
        if (RemoteAdminNames.Any(name => processName.Contains(name, StringComparison.OrdinalIgnoreCase)))
        {
            output.Add(new ScanFinding(
                "远程管理工具",
                item.Name,
                $"识别到名称匹配的远程管理工具。该工具可能是合法软件；请确认是否由本人或组织授权安装。映像：{path}",
                "需确认",
                item.ProcessId));
        }
    }

    private static void EvaluatePersistence(ScanFinding item, List<ScanFinding> output)
    {
        var command = item.Details;
        if (command.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase) ||
            command.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
            command.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
            command.Contains("wscript", StringComparison.OrdinalIgnoreCase) ||
            command.Contains("mshta", StringComparison.OrdinalIgnoreCase) ||
            command.Contains("rundll32", StringComparison.OrdinalIgnoreCase))
        {
            output.Add(new ScanFinding(
                "持久化复核",
                item.Name,
                $"启动项命令包含需要人工复核的路径或脚本宿主特征：{command}。这些特征并不能单独证明恶意。",
                "复核"));
        }
    }

    private static string? ExtractPath(string details)
    {
        const string prefix = "路径：";
        var line = details.Split('\n').FirstOrDefault(x => x.StartsWith(prefix, StringComparison.Ordinal));
        return line is null ? null : line[prefix.Length..].Trim();
    }
}
