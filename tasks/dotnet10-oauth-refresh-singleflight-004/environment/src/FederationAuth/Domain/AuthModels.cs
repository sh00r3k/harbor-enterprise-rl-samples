namespace FederationAuth.Domain;

public sealed class FederationAuthOptions
{
    public TimeSpan AccessTokenLifetime { get; init; } = TimeSpan.FromMinutes(5);
    public TimeSpan RefreshSkew { get; init; } = TimeSpan.FromSeconds(30);
    public string SigningSecret { get; init; } = "federation-hmac-signing-key-256bit-default";
}

public sealed class PrincipalClaimSet
{
    public required string Subject { get; init; }
    public required string Role { get; init; }
    public required string TenantId { get; init; }
    public IReadOnlyList<string> DelegatedScopes { get; init; } = [];
    public string? TenantTier { get; init; }
    public string? ImpersonatorId { get; init; }
    public long AuthTimeEpoch { get; init; }
    public IReadOnlyDictionary<string, string> CustomAttributes { get; init; } =
        new Dictionary<string, string>(StringComparer.Ordinal);

    public PrincipalClaimSet Clone()
    {
        var copiedAttrs = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var kv in CustomAttributes)
        {
            copiedAttrs[kv.Key] = kv.Value;
        }

        return new PrincipalClaimSet
        {
            Subject = Subject,
            Role = Role,
            TenantId = TenantId,
            DelegatedScopes = DelegatedScopes.ToArray(),
            TenantTier = TenantTier,
            ImpersonatorId = ImpersonatorId,
            AuthTimeEpoch = AuthTimeEpoch,
            CustomAttributes = copiedAttrs
        };
    }
}

public sealed class AuthorityTokenResponse
{
    public required string FamilyId { get; init; }
    public required string TenantId { get; init; }
    public required string AccessToken { get; init; }
    public required string RefreshToken { get; init; }
    public required int Generation { get; init; }
    public required DateTimeOffset IssuedAtUtc { get; init; }
    public required DateTimeOffset ExpiresAtUtc { get; init; }
    public required string Subject { get; init; }
    public required string Role { get; init; }
}

public sealed class RefreshExchangeRequest
{
    public required string TenantId { get; init; }
    public required string RefreshToken { get; init; }
    public required PrincipalClaimSet ProjectedClaims { get; init; }
    public required TimeSpan AccessTokenLifetime { get; init; }
}

public sealed class TenantSession
{
    public required string TenantId { get; set; }
    public required string FamilyId { get; set; }
    public required string AccessToken { get; set; }
    public required string RefreshToken { get; set; }
    public required int Generation { get; set; }
    public required DateTimeOffset IssuedAtUtc { get; set; }
    public required DateTimeOffset ExpiresAtUtc { get; set; }
    public bool Revoked { get; set; }
    public required PrincipalClaimSet Claims { get; set; }

    public TenantSession Clone()
    {
        return new TenantSession
        {
            TenantId = TenantId,
            FamilyId = FamilyId,
            AccessToken = AccessToken,
            RefreshToken = RefreshToken,
            Generation = Generation,
            IssuedAtUtc = IssuedAtUtc,
            ExpiresAtUtc = ExpiresAtUtc,
            Revoked = Revoked,
            Claims = Claims.Clone()
        };
    }
}

public sealed record UpstreamDispatchResult(
    bool Accepted,
    string TenantId,
    string RequiredScope,
    int TokenGeneration,
    PrincipalClaimSet Principal);
