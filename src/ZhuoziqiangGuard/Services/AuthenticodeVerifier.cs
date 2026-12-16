using System.Runtime.InteropServices;

namespace ZhuoziqiangGuard.Services;

/// <summary>
/// Verifies an embedded Authenticode signature using the Windows trust provider.
/// This checks the Windows trust policy but deliberately does not perform revocation checking.
/// </summary>
internal static class AuthenticodeVerifier
{
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");

    public static string GetStatus(string filePath)
    {
        if (!OperatingSystem.IsWindows())
            return "Authenticode 验证仅支持 Windows。";

        var pathPtr = IntPtr.Zero;
        var fileInfoPtr = IntPtr.Zero;
        var dataPtr = IntPtr.Zero;
        var data = new WinTrustData
        {
            UiChoice = 2, // WTD_UI_NONE
            RevocationChecks = 0, // WTD_REVOKE_NONE; revocation is not checked
            UnionChoice = 1, // WTD_CHOICE_FILE
            StateAction = 1, // WTD_STATEACTION_VERIFY
            ProviderFlags = 0
        };

        try
        {
            pathPtr = Marshal.StringToCoTaskMemUni(filePath);
            var fileInfo = new WinTrustFileInfo
            {
                StructSize = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                FilePath = pathPtr,
                FileHandle = IntPtr.Zero,
                KnownSubject = IntPtr.Zero
            };
            fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
            data.StructSize = (uint)Marshal.SizeOf<WinTrustData>();
            data.FileInfo = fileInfoPtr;
            dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
            Marshal.StructureToPtr(data, dataPtr, false);

            var status = WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, dataPtr);
            data = Marshal.PtrToStructure<WinTrustData>(dataPtr);

            // Close provider state even when verification fails.
            data.StateAction = 2; // WTD_STATEACTION_CLOSE
            Marshal.StructureToPtr(data, dataPtr, false);
            _ = WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, dataPtr);

            return DescribeStatus(status);
        }
        catch (DllNotFoundException)
        {
            return "Windows 信任验证组件不可用。";
        }
        catch (EntryPointNotFoundException)
        {
            return "Windows 信任验证接口不可用。";
        }
        catch (Exception ex) when (ex is ArgumentException or MarshalDirectiveException or ExternalException)
        {
            return $"Authenticode 验证无法完成：{ex.Message}";
        }
        finally
        {
            if (dataPtr != IntPtr.Zero) Marshal.FreeHGlobal(dataPtr);
            if (fileInfoPtr != IntPtr.Zero) Marshal.FreeHGlobal(fileInfoPtr);
            if (pathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(pathPtr);
        }
    }

    private static string DescribeStatus(int status)
    {
        var code = unchecked((uint)status);
        return code switch
        {
            0x00000000 => "Authenticode：Windows 信任策略验证通过（未执行证书吊销检查）。",
            0x800B0100 => "Authenticode：未发现可验证的签名（不代表恶意）。",
            0x800B0109 => "Authenticode：证书链不受信任（需要复核，不等于恶意）。",
            0x800B0101 => "Authenticode：证书已过期（需要复核）。",
            0x800B010C => "Authenticode：证书已被吊销（高风险，需要人工复核）。",
            0x800B010E => "Authenticode：吊销状态不可用；本版本不执行吊销检查。",
            0x80096010 => "Authenticode：文件摘要与签名不匹配（文件可能被修改，需要复核）。",
            _ => $"Authenticode：验证未通过或状态未知（0x{code:X8}）；请人工复核。"
        };
    }

    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid actionId, IntPtr trustData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint StructSize;
        public IntPtr FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint StructSize;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr FileInfo;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }
}
