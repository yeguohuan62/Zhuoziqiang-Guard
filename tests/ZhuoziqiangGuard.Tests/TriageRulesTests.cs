using Xunit;
using ZhuoziqiangGuard.Models;
using ZhuoziqiangGuard.Services;

namespace ZhuoziqiangGuard.Tests;

public sealed class TriageRulesTests
{
    private readonly TriageRules _rules = new();

    [Fact]
    public void FlagsProcessRunningFromUserWritableTempDirectory()
    {
        var input = new[]
        {
            new ScanFinding("进程", "sample.exe (PID 42)", @"路径：C:\Users\Alice\AppData\Local\Temp\sample.exe", "信息", 42)
        };

        var result = _rules.Evaluate(input);

        Assert.Contains(result, x => x.Category == "需要复核" && x.ProcessId == 42);
    }

    [Fact]
    public void IdentifiesKnownRemoteAdminToolAsReviewOnly()
    {
        var input = new[]
        {
            new ScanFinding("进程", "rustdesk (PID 7)", @"路径：C:\Program Files\RustDesk\rustdesk.exe", "信息", 7)
        };

        var result = _rules.Evaluate(input);

        var finding = Assert.Single(result.Where(x => x.Category == "远程管理工具"));
        Assert.Equal("需确认", finding.Severity);
        Assert.Contains("可能是合法软件", finding.Details);
    }

    [Fact]
    public void FlagsScriptHostPersistenceForManualReview()
    {
        var input = new[]
        {
            new ScanFinding("启动项", "UserRun", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -File C:\Users\Alice\AppData\Roaming\job.ps1")
        };

        var result = _rules.Evaluate(input);

        Assert.Contains(result, x => x.Category == "持久化复核");
    }

    [Fact]
    public void DoesNotFlagOrdinaryProgramFilesPathByItself()
    {
        var input = new[]
        {
            new ScanFinding("进程", "notepad (PID 1)", @"路径：C:\Windows\System32\notepad.exe", "信息", 1)
        };

        Assert.Empty(_rules.Evaluate(input));
    }
}
