using System.Text.Json;
using FederationAuth.Domain;

namespace FederationAuth.Infrastructure;

public sealed class SessionStoreSnapshot
{
    public Dictionary<string, TenantSession> Sessions { get; set; } = new(StringComparer.Ordinal);
}

public sealed class SessionStore
{
    private readonly string? _persistencePath;
    private readonly object _sync = new();
    private readonly SessionStoreSnapshot _state;

    public SessionStore(string? persistencePath = null)
    {
        _persistencePath = persistencePath;
        if (!string.IsNullOrWhiteSpace(_persistencePath))
        {
            var dir = Path.GetDirectoryName(_persistencePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            if (File.Exists(_persistencePath))
            {
                _state = JsonSerializer.Deserialize<SessionStoreSnapshot>(File.ReadAllText(_persistencePath))
                    ?? new SessionStoreSnapshot();
                return;
            }
        }

        _state = new SessionStoreSnapshot();
    }

    public TenantSession? Get(string tenantId)
    {
        lock (_sync)
        {
            return _state.Sessions.TryGetValue(tenantId, out var session) ? session.Clone() : null;
        }
    }

    public void Save(TenantSession session)
    {
        lock (_sync)
        {
            _state.Sessions[session.TenantId] = session.Clone();
            FlushIfConfiguredUnsafe();
        }
    }

    public void MarkRevoked(string tenantId)
    {
        lock (_sync)
        {
            if (_state.Sessions.TryGetValue(tenantId, out var session))
            {
                session.Revoked = true;
                FlushIfConfiguredUnsafe();
            }
        }
    }

    public IReadOnlyList<TenantSession> ListAll()
    {
        lock (_sync)
        {
            return _state.Sessions.Values.Select(s => s.Clone()).ToList();
        }
    }

    private void FlushIfConfiguredUnsafe()
    {
        if (string.IsNullOrWhiteSpace(_persistencePath))
        {
            return;
        }

        var tmpPath = _persistencePath + ".tmp";
        File.WriteAllText(tmpPath, JsonSerializer.Serialize(_state));
        File.Move(tmpPath, _persistencePath, overwrite: true);
    }
}
