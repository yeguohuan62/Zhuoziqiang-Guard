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

        var finding = Assert.Single(result, x => x.Category == "远程管理工具");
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


public sealed class DefenderThreatStatusMapperTests
{
    [Theory]
    [InlineData("1", "需要处理")]
    [InlineData("102", "需要处理")]
    [InlineData("103", "需要处理")]
    [InlineData("105", "需要处理")]
    [InlineData("107", "需要处理")]
    public void ActiveOrFailedThreatStatusesRequireAction(string status, string expectedSeverity)
    {
        var result = DefenderThreatStatusMapper.Assess(status, "False");
        Assert.Equal(expectedSeverity, result.Severity);
    }

    [Theory]
    [InlineData("2", "已处理待复核")]
    [InlineData("3", "已隔离待复核")]
    [InlineData("4", "已处理待复核")]
    [InlineData("6", "已阻止待复核")]
    public void RemediatedOrBlockedStatusesAreNotReportedAsUnconditionallySafe(string status, string expectedSeverity)
    {
        var result = DefenderThreatStatusMapper.Assess(status, "True");
        Assert.Equal(expectedSeverity, result.Severity);
        Assert.Contains("核对", result.Guidance);
    }

    [Fact]
    public void AllowedThreatIsFlaggedForReview()
    {
        var result = DefenderThreatStatusMapper.Assess("5", "True");
        Assert.Equal("高优先级复核", result.Severity);
        Assert.Contains("不代表文件安全", result.Guidance);
    }

    [Fact]
    public void UnknownThreatStatusNeverBecomesSafe()
    {
        var result = DefenderThreatStatusMapper.Assess("999", "False");
        Assert.Equal("需要人工复核", result.Severity);
    }
}
