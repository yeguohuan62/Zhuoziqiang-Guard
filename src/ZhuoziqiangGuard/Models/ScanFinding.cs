namespace ZhuoziqiangGuard.Models;

public sealed record ScanFinding(
    string Category,
    string Name,
    string Details,
    string Severity = "信息",
    int? ProcessId = null);
