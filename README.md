# 卓子强卫士 — Windows 只读扫描原型（源码骨架）

状态：开发原型源码，尚未编译、签名或通过 Windows 实机测试。

## 技术基线
- C# / .NET 10 LTS
- WPF
- Windows x64 优先
- 只读采集；不删除、不隔离、不终止进程、不禁用服务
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
- 单文件哈希设 128 MiB 上限，避免扫描大文件造成不必要的资源消耗
- 风险结果仅提供信息性提示，不把“未签名”“未知地址”单独判定为恶意

## 尚未实现
驱动详细配置、完整 Authenticode 链/吊销验证、YARA、ClamAV、隔离恢复、实时监控、Telegram 官方 API 集成、自动更新、安装器、数字签名。

## 构建
在 Windows 11 + .NET 10 SDK 环境：
```powershell
dotnet restore
dotnet build .\\src\\ZhuoziqiangGuard\\ZhuoziqiangGuard.csproj -c Release
dotnet run --project .\\src\\ZhuoziqiangGuard\\ZhuoziqiangGuard.csproj
```

## 安全说明
本程序是只读盘点原型，不是杀毒软件，也不能证明系统无恶意软件。采集结果受当前用户权限限制。运行前请在隔离测试虚拟机中检查源码。不要将未经审计的构建产物用于生产环境。
