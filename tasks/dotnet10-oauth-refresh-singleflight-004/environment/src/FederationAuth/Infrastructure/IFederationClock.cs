namespace FederationAuth.Infrastructure;

public interface IFederationClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed class SystemFederationClock : IFederationClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

public sealed class ManualFederationClock : IFederationClock
{
    private readonly object _gate = new();
    private DateTimeOffset _utcNow;

    public ManualFederationClock(DateTimeOffset initialUtc)
    {
        _utcNow = initialUtc;
    }

    public DateTimeOffset UtcNow
    {
        get
        {
            lock (_gate)
            {
                return _utcNow;
            }
        }
    }

    public void Advance(TimeSpan delta)
    {
        lock (_gate)
        {
            _utcNow = _utcNow.Add(delta);
        }
    }

    public void Set(DateTimeOffset value)
    {
        lock (_gate)
        {
            _utcNow = value;
        }
    }
}

public sealed class OffsetFederationClock : IFederationClock
{
    private readonly IFederationClock _inner;
    private readonly TimeSpan _offset;

    public OffsetFederationClock(IFederationClock inner, TimeSpan offset)
    {
        _inner = inner;
        _offset = offset;
    }

    public DateTimeOffset UtcNow => _inner.UtcNow.Add(_offset);
}
