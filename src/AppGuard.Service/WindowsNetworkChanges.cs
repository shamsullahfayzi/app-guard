using System.ComponentModel;
using System.Runtime.InteropServices;
using AppGuard.Core;

namespace AppGuard.Service;

internal sealed partial class WindowsNetworkChanges : IDisposable
{
    private delegate void IpCallback(nint context, nint row, int notification);
    private delegate uint PowerCallback(nint context, uint type, nint setting);

    [StructLayout(LayoutKind.Sequential)]
    private struct PowerSubscription
    {
        public nint Callback;
        public nint Context;
    }

    private readonly IpCallback _route;
    private readonly IpCallback _address;
    private readonly PowerCallback _power;
    private GCHandle _callbackLifetime;
    private nint _routeRegistration;
    private nint _addressRegistration;
    private nint _powerRegistration;

    public WindowsNetworkChanges(NetworkEvidence evidence, Action? invalidate = null)
    {
        void Changed(NetworkChange change)
        {
            evidence.Invalidate(change);
            invalidate?.Invoke();
        }

        _route = (_, _, _) => Changed(NetworkChange.Route);
        _address = (_, _, _) => Changed(NetworkChange.Address);
        _power = (_, type, _) =>
        {
            const uint suspend = 4, resumeSuspend = 7, resumeAutomatic = 18;
            if (type == suspend)
            {
                Changed(NetworkChange.PowerSuspend);
            }
            else if (type is resumeSuspend or resumeAutomatic)
            {
                Changed(NetworkChange.PowerResume);
            }
            return 0;
        };
        _callbackLifetime = GCHandle.Alloc(this);
        try
        {
            Check(NotifyRouteChange2(0, Marshal.GetFunctionPointerForDelegate(_route), 0, 0, out _routeRegistration));
            Check(NotifyUnicastIpAddressChange(0, Marshal.GetFunctionPointerForDelegate(_address), 0, 0, out _addressRegistration));
            var subscription = new PowerSubscription { Callback = Marshal.GetFunctionPointerForDelegate(_power) };
            const uint deviceNotifyCallback = 2;
            Check(PowerRegisterSuspendResumeNotification(deviceNotifyCallback, in subscription, out _powerRegistration));
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        bool powerStopped = _powerRegistration == 0 || PowerUnregisterSuspendResumeNotification(_powerRegistration) == 0;
        bool addressStopped = _addressRegistration == 0 || CancelMibChangeNotify2(_addressRegistration) == 0;
        bool routeStopped = _routeRegistration == 0 || CancelMibChangeNotify2(_routeRegistration) == 0;
        if (powerStopped) _powerRegistration = 0;
        if (addressStopped) _addressRegistration = 0;
        if (routeStopped) _routeRegistration = 0;
        // Keep callbacks rooted if Windows could still call one.
        if (powerStopped && addressStopped && routeStopped && _callbackLifetime.IsAllocated) _callbackLifetime.Free();
    }

    private static void Check(uint error)
    {
        if (error != 0) throw new Win32Exception((int)error);
    }

    [LibraryImport("iphlpapi.dll")]
    private static partial uint NotifyRouteChange2(ushort family, nint callback, nint context, byte initial, out nint handle);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint NotifyUnicastIpAddressChange(ushort family, nint callback, nint context, byte initial, out nint handle);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint CancelMibChangeNotify2(nint handle);

    [LibraryImport("powrprof.dll")]
    private static partial uint PowerRegisterSuspendResumeNotification(uint flags, in PowerSubscription subscription, out nint handle);

    [LibraryImport("powrprof.dll")]
    private static partial uint PowerUnregisterSuspendResumeNotification(nint handle);
}
