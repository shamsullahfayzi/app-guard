namespace AppGuard.Network;

public sealed class WfpException : Exception
{
    internal WfpException(string operation, uint nativeCode)
        : base($"{operation} failed with WFP status 0x{nativeCode:X8}.")
    {
        NativeCode = nativeCode;
    }

    public uint NativeCode { get; }
}
