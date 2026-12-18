namespace ZhuoziqiangGuard.Services;

public sealed record DefenderThreatAssessment(string Label, string Severity, string Guidance);

/// <summary>
/// Maps Microsoft Defender MSFT_MpThreatDetection ThreatStatusID values.
/// Unknown values are deliberately treated as requiring review.
/// </summary>
public static class DefenderThreatStatusMapper
{
    public static DefenderThreatAssessment Assess(string statusId, string actionSuccess)
    {
        var success = actionSuccess.Equals("True", StringComparison.OrdinalIgnoreCase);
        return statusId switch
        {
            "1" => new("检测到，尚未确认处置", "需要处理",
                "威胁当前处于检测状态；请在 Windows 安全中心保护历史中执行并确认隔离或清除。"),
            "2" => new("已清理", success ? "已处理待复核" : "状态冲突需复核",
                "Defender 状态为已清理；请核对保护历史和资源状态。"),
            "3" => new("已隔离", success ? "已隔离待复核" : "状态冲突需复核",
                "Defender 状态为已隔离；请确认隔离区记录及是否需要进一步处理。"),
            "4" => new("已移除", success ? "已处理待复核" : "状态冲突需复核",
                "Defender 状态为已移除；请核对保护历史。"),
            "5" => new("已允许/加入允许列表", "高优先级复核",
                "该威胁被允许执行或加入允许列表，不代表文件安全；请确认是否为用户主动允许。"),
            "6" => new("已阻止", "已阻止待复核",
                "Defender 报告威胁已阻止；请检查是否仍有残留文件或持久化项。"),
            "102" => new("隔离失败", "需要处理",
                "Defender 报告隔离失败；请在 Windows 安全中心保护历史中处理。"),
            "103" => new("移除失败", "需要处理",
                "Defender 报告移除失败；请在 Windows 安全中心保护历史中处理。"),
            "104" => new("允许操作失败", "需要处理",
                "Defender 报告允许操作失败；请检查保护历史。"),
            "105" => new("处置已放弃/未完成", "需要处理",
                "Defender 未确认完成处置；请检查保护历史。"),
            "107" => new("阻止操作失败", "需要处理",
                "Defender 报告阻止操作失败；请检查保护历史及当前文件状态。"),
            _ => new("未知威胁状态", "需要人工复核",
                "当前版本无法解释该 Defender 状态代码；不得将其判定为安全或已清除。")
        };
    }
}
