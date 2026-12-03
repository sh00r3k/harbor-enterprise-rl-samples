using FederationAuth.Domain;
using FederationAuth.Infrastructure;

namespace FederationAuth.Services;

public sealed class FederationAuthClient
{
    private readonly SessionStore _sessionStore;
    private readonly IOidcAuthority _authority;
    private readonly ClaimsProjectionMapper _mapper;
    private readonly RefreshSingleFlightCoordinator _singleFlight;
    private readonly IFederationClock _clock;
    private readonly FederationAuthOptions _options;

    public FederationAuthClient(
        SessionStore sessionStore,
        IOidcAuthority authority,
        ClaimsProjectionMapper mapper,
        RefreshSingleFlightCoordinator singleFlight,
        IFederationClock clock,
        FederationAuthOptions? options = null)
    {
        _sessionStore = sessionStore;
        _authority = authority;
        _mapper = mapper;
        _singleFlight = singleFlight;
        _clock = clock;
        _options = options ?? new FederationAuthOptions();
    }

    public async Task<TenantSession> EstablishSessionAsync(
        string tenantId,
        PrincipalClaimSet initialClaims,
        CancellationToken ct = default)
    {
        var grant = await _authority.IssueInitialGrantAsync(
            tenantId,
            initialClaims,
            _options.AccessTokenLifetime,
            ct).ConfigureAwait(false);

        var session = _mapper.BuildInitialSession(grant, initialClaims);
        _sessionStore.Save(session);
        return session;
    }

    public async Task<TenantSession> GetValidSessionAsync(string tenantId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        var session = _sessionStore.Get(tenantId)
            ?? throw new FederationAuthException(
                "session_not_found_error",
                $"No active federation session found for tenant '{tenantId}'.");

        if (session.Revoked || _authority.IsFamilyRevoked(session.FamilyId))
        {
            _sessionStore.MarkRevoked(tenantId);
            throw new FederationAuthException(
                "session_revoked_error",
                $"Session family '{session.FamilyId}' for tenant '{tenantId}' is revoked.");
        }

        if (session.ExpiresAtUtc > _clock.UtcNow)
        {
            return session;
        }

        return await _singleFlight.RunAsync(
            tenantId,
            async innerCt =>
            {
                var projectedClaims = _mapper.ProjectClaimsForRefresh(session);
                var exchangeReq = new RefreshExchangeRequest
                {
                    TenantId = tenantId,
                    RefreshToken = session.RefreshToken,
                    ProjectedClaims = projectedClaims,
                    AccessTokenLifetime = _options.AccessTokenLifetime
                };

                var refreshedGrant = await _authority
                    .ExchangeRefreshTokenAsync(exchangeReq, innerCt)
                    .ConfigureAwait(false);

                var updated = _mapper.BuildRefreshedSession(session, refreshedGrant);
                _sessionStore.Save(updated);
                return updated;
            },
            ct).ConfigureAwait(false);
    }
}
