using DocumentVault.Domain;

namespace DocumentVault.Context;

public interface IVaultCallerContext
{
    int CurrentUserId { get; }
    string CorrelationId { get; }
    bool IsAuthenticated { get; }
    int RequireCallerId();
    IDisposable Impersonate(int userId, string? correlationId = null);
}

public sealed class AmbientVaultCallerContext : IVaultCallerContext
{
    private sealed record CallerFrame(int UserId, string CorrelationId);

    private static readonly AsyncLocal<CallerFrame?> CurrentFrame = new();

    public int CurrentUserId => CurrentFrame.Value?.UserId ?? 0;

    public string CorrelationId => CurrentFrame.Value?.CorrelationId ?? string.Empty;

    public bool IsAuthenticated => CurrentUserId > 0;

    public int RequireCallerId()
    {
        var uid = CurrentUserId;
        if (uid <= 0)
        {
            throw VaultAccessException.UnauthenticatedCaller();
        }
        return uid;
    }

    public IDisposable Impersonate(int userId, string? correlationId = null)
    {
        if (userId <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(userId), "User ID must be positive.");
        }

        var previous = CurrentFrame.Value;
        var corr = string.IsNullOrWhiteSpace(correlationId)
            ? $"req-{Guid.NewGuid():N}"
            : correlationId;

        CurrentFrame.Value = new CallerFrame(userId, corr);
        return new RestoreScope(() => CurrentFrame.Value = previous);
    }

    private sealed class RestoreScope(Action restore) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                restore();
            }
        }
    }
}
