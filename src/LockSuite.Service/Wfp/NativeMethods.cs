using System;
using System.Runtime.InteropServices;

namespace LockSuite.Service.Wfp;

[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct FWPM_DISPLAY_DATA0
{
    [MarshalAs(UnmanagedType.LPWStr)]
    public string name;
    [MarshalAs(UnmanagedType.LPWStr)]
    public string? description;
}

[StructLayout(LayoutKind.Sequential)]
public struct FWPM_SESSION0
{
    public Guid sessionKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public uint txnWaitTimeoutInMSec;
    public uint processId;
    public IntPtr sid;
    public IntPtr username;
    [MarshalAs(UnmanagedType.Bool)]
    public bool kernelMode;
}

[StructLayout(LayoutKind.Sequential)]
public struct FWPM_SUBLAYER0
{
    public Guid subLayerKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public ushort flags;
    public IntPtr providerKey;
    public FWP_BYTE_BLOB providerData;
    public ushort weight;
}

[StructLayout(LayoutKind.Sequential)]
public struct FWP_BYTE_BLOB
{
    public uint size;
    public IntPtr data;
}

[StructLayout(LayoutKind.Sequential)]
public struct FWP_V4_ADDR_AND_MASK
{
    public uint addr;
    public uint mask;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct FWP_V6_ADDR_AND_MASK
{
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
    public byte[] addr;
    public byte prefixLength;
}

[StructLayout(LayoutKind.Explicit)]
public struct FWP_VALUE0
{
    [FieldOffset(0)]
    public uint type;
    [FieldOffset(8)]
    public byte uint8;
    [FieldOffset(8)]
    public ushort uint16;
    [FieldOffset(8)]
    public uint uint32;
    [FieldOffset(8)]
    public IntPtr uint64;
    [FieldOffset(8)]
    public IntPtr byteBlob;
    [FieldOffset(8)]
    public IntPtr v4AddrMask;
    [FieldOffset(8)]
    public IntPtr byteArray16;
}

[StructLayout(LayoutKind.Explicit)]
public struct FWP_CONDITION_VALUE0
{
    [FieldOffset(0)]
    public uint type;
    [FieldOffset(8)]
    public byte uint8;
    [FieldOffset(8)]
    public ushort uint16;
    [FieldOffset(8)]
    public uint uint32;
    [FieldOffset(8)]
    public ulong uint64;
    [FieldOffset(8)]
    public IntPtr byteBlob;
    [FieldOffset(8)]
    public IntPtr v4AddrMask;
    [FieldOffset(8)]
    public IntPtr byteArray16;
    [FieldOffset(8)]
    public IntPtr sd;
    [FieldOffset(8)]
    public IntPtr v6AddrMask;
}

[StructLayout(LayoutKind.Sequential)]
public struct FWPM_FILTER_CONDITION0
{
    public Guid fieldKey;
    public uint matchType;
    public FWP_CONDITION_VALUE0 conditionValue;
}

[StructLayout(LayoutKind.Sequential)]
public struct FWPM_ACTION0
{
    public uint type;
    public Guid filterType;
}

[StructLayout(LayoutKind.Sequential)]
public struct FWPM_FILTER0
{
    public Guid filterKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public IntPtr providerKey;
    public FWP_BYTE_BLOB providerData;
    public Guid layerKey;
    public Guid subLayerKey;
    public FWP_VALUE0 weight;
    public uint numFilterConditions;
    public IntPtr filterCondition;
    public FWPM_ACTION0 action;
    private readonly uint _contextPad; // 4 bytes de alineacion para la union en x64 (offset 148..152)
    public Guid providerContextKey;    // 16 bytes (offset 152..168)
    public IntPtr reserved;            // 8 bytes (offset 168..176)
    public ulong filterId;             // 8 bytes (offset 176..184)
    public FWP_VALUE0 effectiveWeight; // 16 bytes (offset 184..200)
}

[StructLayout(LayoutKind.Sequential)]
public struct FWPM_FILTER_ENUM_TEMPLATE0
{
    public IntPtr providerKey;
    public Guid layerKey;
    public uint enumType;
    public uint flags;
    public IntPtr providerContextTemplate;
    public uint numFilterConditions;
    public IntPtr filterCondition;
    public uint actionMask;
    public IntPtr calloutKey;
}

public static class NativeMethods
{
    private const string Fwpuclnt = "fwpuclnt.dll";

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmEngineOpen0(
        [MarshalAs(UnmanagedType.LPWStr)] string? serverName,
        uint authnService,
        IntPtr authIdentity,
        in FWPM_SESSION0 session,
        out IntPtr engineHandle
    );

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmSubLayerAdd0(
        IntPtr engineHandle,
        in FWPM_SUBLAYER0 subLayer,
        IntPtr sd
    );

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmSubLayerDeleteByKey0(
        IntPtr engineHandle,
        in Guid key
    );

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmFilterAdd0(
        IntPtr engineHandle,
        in FWPM_FILTER0 filter,
        IntPtr sd,
        out ulong id
    );

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmFilterDeleteById0(
        IntPtr engineHandle,
        ulong id
    );

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmFilterDeleteByKey0(
        IntPtr engineHandle,
        in Guid key
    );

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmFilterCreateEnumHandle0(
        IntPtr engineHandle,
        IntPtr enumTemplate,
        out IntPtr enumHandle
    );

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmFilterCreateEnumHandle0(
        IntPtr engineHandle,
        in FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate,
        out IntPtr enumHandle
    );

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmFilterEnum0(
        IntPtr engineHandle,
        IntPtr enumHandle,
        uint numEntriesRequested,
        out IntPtr entries,
        out uint numEntriesReturned
    );

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmFilterDestroyEnumHandle0(
        IntPtr engineHandle,
        IntPtr enumHandle
    );

    [DllImport(Fwpuclnt, ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern uint FwpmGetAppIdFromFileName0(
        [MarshalAs(UnmanagedType.LPWStr)] string fileName,
        out IntPtr appIdBlobPtr
    );

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern void FwpmFreeMemory0(ref IntPtr p);

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport(Fwpuclnt, ExactSpelling = true)]
    public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);
}
