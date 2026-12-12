namespace AppGuard.Network;

/// <summary>Reports a WFP verification failure without including application paths or traffic data.</summary>
public sealed class WfpReadbackException : InvalidOperationException
{
    internal WfpReadbackException(string message) : base(message) { }
}
