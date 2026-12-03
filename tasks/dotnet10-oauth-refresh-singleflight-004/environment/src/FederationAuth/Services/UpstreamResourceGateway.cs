using FederationAuth.Domain;
using FederationAuth.Infrastructure;

namespace FederationAuth.Services;

public sealed class UpstreamResourceGateway
{
    private readonly FederationAuthClient _authClient;
    private readonly TokenEnvelopeCodec _codec;
    private readonly IOidcAuthority _authority;
    private readonly IFederationClock _upstreamClock;

    public UpstreamResourceGateway(
        FederationAuthClient authClient,
        TokenEnvelopeCodec codec,
        IOidcAuthority authority,
        IFederationClock? upstreamClock = null,
        IFederationClock? clientClock = null)
    {
        _authClient = authClient;
        _codec = codec;
        _authority = authority;
        _upstreamClock = upstreamClock
            ?? new OffsetFederationClock(clientClock ?? new SystemFederationClock(), TimeSpan.FromSeconds(15));
    }

    public async Task<UpstreamDispatchResult> DispatchAsync(
        string tenantId,
        string requiredScope,
        CancellationToken ct = default)
    {
        var session = await _authClient.GetValidSessionAsync(tenantId, ct).ConfigureAwait(false);
        var envelope = _codec.DecodeAndVerify(session.AccessToken);

        if (_authority.IsFamilyRevoked(envelope.FamilyId))
        {
            throw new FederationAuthException(
                "session_revoked_error",
                $"Upstream gateway rejected token from revoked family '{envelope.FamilyId}'.");
        }

        if (envelope.ExpiresAtUtc <= _upstreamClock.UtcNow)
        {
            throw new FederationAuthException(
                "token_expired_upstream_error",
                $"Access token for tenant '{tenantId}' expired at '{envelope.ExpiresAtUtc:O}' relative to upstream clock '{_upstreamClock.UtcNow:O}'.");
        }

        if (!string.IsNullOrWhiteSpace(requiredScope) &&
            !envelope.Claims.DelegatedScopes.Contains(requiredScope, StringComparer.Ordinal))
        {
            throw new FederationAuthException(
                "unauthorized_scope_error",
                $"Access token for tenant '{tenantId}' is missing required delegated scope '{requiredScope}'.");
        }

        return new UpstreamDispatchResult(
            Accepted: true,
            TenantId: tenantId,
            RequiredScope: requiredScope,
            TokenGeneration: envelope.Generation,
            Principal: envelope.Claims);
    }
}
