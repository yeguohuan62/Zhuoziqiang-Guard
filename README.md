# 卓子强卫士 — Windows 安全扫描开发版

状态：开发版；GitHub Actions 已通过源码测试与 Windows x64 发布流程。尚未完成 Windows 实机扫描/隔离验收。

## 技术基线
- C# / .NET 10 LTS
- WPF
- Windows x64 优先
- 系统盘点模块只读；病毒扫描调用 Microsoft Defender，处置遵循 Defender 当前策略；卓子强卫士本身不自行删除系统文件
- 不读取 Telegram 会话文件、Cookie、密码、验证码或聊天内容

## 当前实现
- 当前用户可见进程清单（PID、进程名、路径；路径不可访问时标记为空）
- 当前 TCP 连接清单（本地/远端地址、端口、状态）
- 启动项注册表只读枚举（HKCU/HKLM Run 与 RunOnce）
- 服务状态与服务进程 PID 只读枚举（通过系统目录中的 `sc.exe queryex`）
- 计划任务只读枚举（通过固定参数调用 Windows `schtasks.exe`）
- 进程映像 SHA-256 与 Windows WinVerifyTrust Authenticode 信任策略验证；当前不执行证书吊销检查，不把无签名直接判为恶意
- 扫描采集放到后台任务，避免同步盘点阻塞 WPF UI
- 扫描结果可导出为带时间戳的 JSON 报告；导出前提示报告可能含设备路径和网络端点等信息
- 保守型复核规则：标记用户可写目录进程、常见远程管理工具名称及部分高风险启动项特征；只提示人工核验，不自动定性
- Microsoft Defender 按需扫描：快速扫描、指定文件/目录自定义扫描；扫描需以管理员身份运行；单次扫描最长 6 小时，用户取消时请求 Defender 原生取消；读取新检测、近期状态变更及仍未解决/处置失败的 Defender 威胁记录；区分已清理、已隔离、已移除、已允许、处置失败和未知状态；退出代码 2 按“需要处理或扫描错误”显示，不视为安全
- 单文件哈希设 128 MiB 上限，避免扫描大文件造成不必要的资源消耗
- 风险结果仅提供信息性提示，不把“未签名”“未知地址”单独判定为恶意

## 尚未实现
YARA-X/ClamAV 补充检测引擎、卓子强卫士自有隔离区与恢复、实时监控、Telegram 官方 API 集成、自动更新、安装器、数字签名及 Windows 实机验收。

## 构建
在 Windows 11 + .NET 10 SDK 环境：
```powershell
dotnet restore
dotnet build .\\src\\ZhuoziqiangGuard\\ZhuoziqiangGuard.csproj -c Release
dotnet run --project .\\src\\ZhuoziqiangGuard\\ZhuoziqiangGuard.csproj
```

## 安全说明
本程序仍处于开发阶段。Microsoft Defender 扫描依赖 Windows Defender 服务、策略、病毒定义及管理员权限；未发现检测记录不代表系统绝对安全。退出代码 0 可能表示未发现恶意软件，也可能表示检测到并成功修复；退出代码 2 可能表示检测到但未修复、需要用户操作或扫描错误。请检查 Windows 安全中心保护历史。尚未完成 Windows 实机扫描和隔离验收，不要作为唯一安全防护或生产环境杀毒软件。
