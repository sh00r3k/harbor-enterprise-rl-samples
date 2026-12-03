using FederationAuth.Domain;

namespace FederationAuth.Services;

public sealed class ClaimsProjectionMapper
{
    public TenantSession BuildInitialSession(AuthorityTokenResponse grant, PrincipalClaimSet initialClaims)
    {
        return new TenantSession
        {
            TenantId = grant.TenantId,
            FamilyId = grant.FamilyId,
            AccessToken = grant.AccessToken,
            RefreshToken = grant.RefreshToken,
            Generation = grant.Generation,
            IssuedAtUtc = grant.IssuedAtUtc,
            ExpiresAtUtc = grant.ExpiresAtUtc,
            Revoked = false,
            Claims = initialClaims.Clone()
        };
    }

    public PrincipalClaimSet ProjectClaimsForRefresh(TenantSession currentSession)
    {
        return new PrincipalClaimSet
        {
            Subject = currentSession.Claims.Subject,
            Role = currentSession.Claims.Role,
            TenantId = currentSession.TenantId
        };
    }

    public TenantSession BuildRefreshedSession(TenantSession previousSession, AuthorityTokenResponse refreshedGrant)
    {
        var rebuiltClaims = new PrincipalClaimSet
        {
            Subject = refreshedGrant.Subject,
            Role = refreshedGrant.Role,
            TenantId = refreshedGrant.TenantId
        };

        return new TenantSession
        {
            TenantId = refreshedGrant.TenantId,
            FamilyId = refreshedGrant.FamilyId,
            AccessToken = refreshedGrant.AccessToken,
            RefreshToken = refreshedGrant.RefreshToken,
            Generation = refreshedGrant.Generation,
            IssuedAtUtc = refreshedGrant.IssuedAtUtc,
            ExpiresAtUtc = refreshedGrant.ExpiresAtUtc,
            Revoked = false,
            Claims = rebuiltClaims
        };
    }
}
