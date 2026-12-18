# 补充恶意软件检测引擎选型（2026-12-18）

## 结论

第一优先级评估 **YARA-X**，第二阶段评估 **ClamAV**；Microsoft Defender 继续作为当前主要处置引擎。YARA-X/ClamAV 均不能单独替代完整的终端防护产品。

| 项目 | 用途 | 许可证 | Windows | 决策 |
|---|---|---|---|---|
| Microsoft Defender MpCmdRun | 实际反恶意软件扫描及按系统策略处置 | Windows 组件，按微软条款使用 | 原生 | 当前已接入；依赖系统启用、管理员权限和安全情报 |
| YARA-X | 基于规则的文件/目录特征检测 | BSD-3-Clause | 官方提供 Windows 预编译版本 | P1 首选；适合独立进程调用，便于保留许可证边界 |
| ClamAV | 病毒签名库及文件扫描 | GPL-2.0 | 官方文档列出 Windows 10/11 支持 | P2 评估；需核对二进制分发、依赖、数据库更新和 GPL 合规 |
| 原版 YARA | 规则扫描 | GPL-3.0 | Windows 可用 | 不优先；YARA-X 已稳定且原版进入维护模式 |

## 风险与约束

- YARA-X 命中只代表规则匹配，不等同于最终恶意判定；规则质量、来源、误报率和更新签名必须纳入评估。
- 仅采用经过审查的规则来源；每次规则包更新需验证签名/哈希、版本、来源和回滚能力。
- 外部扫描器通过受限子进程调用，固定可执行文件路径和参数，不拼接 shell 命令；扫描结果以结构化输出/退出码解析。
- 不将未知文件自动删除。进入隔离前须完成文件哈希、原始路径、ACL/权限、大小、签名、引擎结论、时间戳和审计记录；隔离区需限制普通用户写入并支持校验恢复。
- ClamAV GPL-2.0 与闭源分发方案存在许可证合规事项，集成方式需由法律/合规人员复核；不能仅凭“独立进程”就断言没有义务。
- YARA-X BSD-3-Clause 仍需随分发保留版权声明、许可证文本及免责声明。
- 不下载或自动执行第三方样本；测试使用 EICAR 标准测试文件或自制无害测试样本，并在隔离虚拟机验证。

## 开发任务

1. P1：YARA-X Windows x64 CLI 版本、SHA-256 固定、签名/来源验证、超时和输出解析原型。
2. P1：建立最小自有规则集，规则需有作者、来源、版本、测试样本和误报说明。
3. P2：评估 ClamAV Windows 包、freshclam 更新链、GPL 义务、性能及与 Defender 的结果去重。
4. P2：统一检测结果模型：引擎、规则/威胁 ID、证据、置信度、扫描范围、引擎版本、数据库版本、处置状态。
5. P3：隔离区、恢复校验、操作审计与误报回滚；默认需用户确认，不静默删除。

## 官方参考

- YARA-X: https://github.com/VirusTotal/yara-x
- YARA-X 安装与 Windows 预编译包: https://virustotal.github.io/yara-x/docs/intro/installation/
- ClamAV 文档及许可证: https://docs.clamav.net/
- Microsoft Defender MpCmdRun: https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus
