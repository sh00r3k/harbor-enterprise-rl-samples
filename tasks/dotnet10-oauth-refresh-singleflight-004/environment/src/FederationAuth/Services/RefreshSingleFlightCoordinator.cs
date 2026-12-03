using System.Collections.Concurrent;
using FederationAuth.Domain;

namespace FederationAuth.Services;

public sealed class RefreshSingleFlightCoordinator
{
    private readonly ConcurrentDictionary<string, Task<TenantSession>> _inflight = new(StringComparer.Ordinal);

    public async Task<TenantSession> RunAsync(
        string tenantId,
        Func<CancellationToken, Task<TenantSession>> refreshFactory,
        CancellationToken ct = default)
    {
        if (_inflight.TryGetValue(tenantId, out var existing))
        {
            return await existing.WaitAsync(ct).ConfigureAwait(false);
        }

        await Task.Yield();
        var task = refreshFactory(ct);
        _inflight[tenantId] = task;

        var result = await task.ConfigureAwait(false);
        _inflight.TryRemove(tenantId, out _);
        return result;
    }
}
