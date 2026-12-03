using FederationAuth.Domain;

namespace FederationAuth.Infrastructure;

public interface IOidcAuthority
{
    Task<AuthorityTokenResponse> IssueInitialGrantAsync(
        string tenantId,
        PrincipalClaimSet initialClaims,
        TimeSpan accessLifetime,
        CancellationToken ct = default);

    Task<AuthorityTokenResponse> ExchangeRefreshTokenAsync(
        RefreshExchangeRequest request,
        CancellationToken ct = default);

    bool IsFamilyRevoked(string familyId);

    int GetExchangeAttempts(string tenantId);
}

public sealed class RotatingOidcAuthority : IOidcAuthority
{
    private sealed class FamilyRecord
    {
        public required string FamilyId { get; init; }
        public required string TenantId { get; init; }
        public required string Subject { get; init; }
        public required string Role { get; init; }
        public required string ActiveRefreshToken { get; set; }
        public HashSet<string> ConsumedRefreshTokens { get; } = new(StringComparer.Ordinal);
        public int Generation { get; set; }
        public bool Revoked { get; set; }
    }

    private readonly IFederationClock _clock;
    private readonly TokenEnvelopeCodec _codec;
    private readonly TimeSpan _networkLatency;
    private readonly object _gate = new();
    private readonly Dictionary<string, FamilyRecord> _families = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _exchangeAttempts = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _transientFailuresRemaining = new(StringComparer.Ordinal);

    public RotatingOidcAuthority(
        IFederationClock clock,
        TokenEnvelopeCodec codec,
        TimeSpan? networkLatency = null)
    {
        _clock = clock;
        _codec = codec;
        _networkLatency = networkLatency ?? TimeSpan.FromMilliseconds(15);
    }

    public void InjectTransientFailures(string tenantId, int count)
    {
        lock (_gate)
        {
            _transientFailuresRemaining[tenantId] = Math.Max(0, count);
        }
    }

    public bool IsFamilyRevoked(string familyId)
    {
        lock (_gate)
        {
            return _families.TryGetValue(familyId, out var fam) && fam.Revoked;
        }
    }

    public int GetExchangeAttempts(string tenantId)
    {
        lock (_gate)
        {
            return _exchangeAttempts.TryGetValue(tenantId, out var count) ? count : 0;
        }
    }

    public Task<AuthorityTokenResponse> IssueInitialGrantAsync(
        string tenantId,
        PrincipalClaimSet initialClaims,
        TimeSpan accessLifetime,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        lock (_gate)
        {
            var familyId = $"fam_{Guid.NewGuid():N}";
            var refresh = $"rt_{familyId}_g1_{Guid.NewGuid():N}";
            var now = _clock.UtcNow;
            var exp = now.Add(accessLifetime);

            var fam = new FamilyRecord
            {
                FamilyId = familyId,
                TenantId = tenantId,
                Subject = initialClaims.Subject,
                Role = initialClaims.Role,
                ActiveRefreshToken = refresh,
                Generation = 1,
                Revoked = false
            };
            _families[familyId] = fam;

            var access = _codec.Encode(familyId, 1, now, exp, initialClaims);
            return Task.FromResult(new AuthorityTokenResponse
            {
                FamilyId = familyId,
                TenantId = tenantId,
                AccessToken = access,
                RefreshToken = refresh,
                Generation = 1,
                IssuedAtUtc = now,
                ExpiresAtUtc = exp,
                Subject = fam.Subject,
                Role = fam.Role
            });
        }
    }

    public async Task<AuthorityTokenResponse> ExchangeRefreshTokenAsync(
        RefreshExchangeRequest request,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (_networkLatency > TimeSpan.Zero)
        {
            await Task.Delay(_networkLatency, ct).ConfigureAwait(false);
        }

        lock (_gate)
        {
            if (_transientFailuresRemaining.TryGetValue(request.TenantId, out var remaining) && remaining > 0)
            {
                _transientFailuresRemaining[request.TenantId] = remaining - 1;
                throw new FederationAuthException(
                    "transient_authority_error",
                    $"Transient OIDC authority transport timeout for tenant '{request.TenantId}'.");
            }

            _exchangeAttempts[request.TenantId] = GetExchangeAttempts(request.TenantId) + 1;

            var family = FindFamilyByRefreshTokenUnsafe(request.RefreshToken)
                ?? throw new FederationAuthException(
                    "session_not_found_error",
                    "Provided refresh token does not match any registered token family.");

            if (!string.Equals(family.TenantId, request.TenantId, StringComparison.Ordinal))
            {
                throw new FederationAuthException(
                    "session_not_found_error",
                    "Refresh token tenant binding mismatch.");
            }

            if (family.Revoked)
            {
                throw new FederationAuthException(
                    "session_revoked_error",
                    $"Token family '{family.FamilyId}' has already been revoked.");
            }

            if (family.ConsumedRefreshTokens.Contains(request.RefreshToken))
            {
                family.Revoked = true;
                throw new FederationAuthException(
                    "refresh_token_replayed_error",
                    $"One-time refresh token reuse detected for family '{family.FamilyId}'; family revoked.");
            }

            family.ConsumedRefreshTokens.Add(request.RefreshToken);
            family.Generation += 1;

            var nextRefresh = $"rt_{family.FamilyId}_g{family.Generation}_{Guid.NewGuid():N}";
            family.ActiveRefreshToken = nextRefresh;

            var now = _clock.UtcNow;
            var exp = now.Add(request.AccessTokenLifetime);

            var boundClaims = new PrincipalClaimSet
            {
                Subject = family.Subject,
                Role = family.Role,
                TenantId = family.TenantId,
                DelegatedScopes = request.ProjectedClaims.DelegatedScopes.ToArray(),
                TenantTier = request.ProjectedClaims.TenantTier,
                ImpersonatorId = request.ProjectedClaims.ImpersonatorId,
                AuthTimeEpoch = request.ProjectedClaims.AuthTimeEpoch,
                CustomAttributes = new Dictionary<string, string>(request.ProjectedClaims.CustomAttributes, StringComparer.Ordinal)
            };

            var access = _codec.Encode(family.FamilyId, family.Generation, now, exp, boundClaims);
            return new AuthorityTokenResponse
            {
                FamilyId = family.FamilyId,
                TenantId = family.TenantId,
                AccessToken = access,
                RefreshToken = nextRefresh,
                Generation = family.Generation,
                IssuedAtUtc = now,
                ExpiresAtUtc = exp,
                Subject = family.Subject,
                Role = family.Role
            };
        }
    }

    private FamilyRecord? FindFamilyByRefreshTokenUnsafe(string refreshToken)
    {
        foreach (var fam in _families.Values)
        {
            if (string.Equals(fam.ActiveRefreshToken, refreshToken, StringComparison.Ordinal) ||
                fam.ConsumedRefreshTokens.Contains(refreshToken))
            {
                return fam;
            }
        }

        return null;
    }
}
