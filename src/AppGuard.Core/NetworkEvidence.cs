namespace AppGuard.Core;

[Flags]
public enum NetworkChange
{
    None = 0,
    Route = 1,
    Address = 2,
    PowerSuspend = 4,
    PowerResume = 8
}

/// <summary>Holds one observation and rejects completions from before a network transition.</summary>
public sealed class NetworkEvidence
{
    private readonly Lock _gate = new();
    private long _generation = 1;
    private NetworkObservation? _observation;
    private NetworkChange _pending;

    public void Invalidate(NetworkChange change)
    {
        lock (_gate)
        {
            _generation = checked(_generation + 1);
            _observation = null;
            _pending |= change;
        }
    }

    public bool TryPublish(NetworkObservation observation)
    {
        ArgumentNullException.ThrowIfNull(observation);
        lock (_gate)
        {
            if (observation.Generation != _generation ||
                (_observation is not null && observation.ObservedAt <= _observation.ObservedAt))
            {
                return false;
            }
            _observation = observation;
            return true;
        }
    }

    public (long Generation, NetworkObservation? Observation) Read()
    {
        lock (_gate)
        {
            return (_generation, _observation);
        }
    }

    public (long Generation, NetworkChange Changes) TakeChanges()
    {
        lock (_gate)
        {
            var changes = _pending;
            _pending = NetworkChange.None;
            return (_generation, changes);
        }
    }
}
