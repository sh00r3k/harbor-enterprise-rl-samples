using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FederationAuth.Domain;

namespace FederationAuth.Infrastructure;

public sealed record VerifiedTokenEnvelope(
    string FamilyId,
    int Generation,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    PrincipalClaimSet Claims);

public sealed class TokenEnvelopeCodec
{
    private readonly byte[] _secretBytes;

    private sealed class WireHeader
    {
        public string Alg { get; set; } = "HS256";
        public string Typ { get; set; } = "FAT+JWT";
    }

    private sealed class WirePayload
    {
        public string Sub { get; set; } = "";
        public string Role { get; set; } = "";
        public string Tid { get; set; } = "";
        public string Fid { get; set; } = "";
        public int Gen { get; set; }
        public long Iat { get; set; }
        public long Exp { get; set; }
        public long AuthTime { get; set; }
        public string[] DelegatedScopes { get; set; } = [];
        public string? TenantTier { get; set; }
        public string? ImpersonatorId { get; set; }
        public Dictionary<string, string> CustomClaims { get; set; } = new(StringComparer.Ordinal);
    }

    public TokenEnvelopeCodec(string signingSecret)
    {
        if (string.IsNullOrWhiteSpace(signingSecret))
        {
            throw new ArgumentException("Signing secret must not be empty.", nameof(signingSecret));
        }

        _secretBytes = Encoding.UTF8.GetBytes(signingSecret);
    }

    public string Encode(
        string familyId,
        int generation,
        DateTimeOffset issuedAtUtc,
        DateTimeOffset expiresAtUtc,
        PrincipalClaimSet claims)
    {
        var headerJson = JsonSerializer.SerializeToUtf8Bytes(new WireHeader());
        var custom = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var kv in claims.CustomAttributes)
        {
            custom[kv.Key] = kv.Value;
        }

        var payload = new WirePayload
        {
            Sub = claims.Subject,
            Role = claims.Role,
            Tid = claims.TenantId,
            Fid = familyId,
            Gen = generation,
            Iat = issuedAtUtc.ToUnixTimeSeconds(),
            Exp = expiresAtUtc.ToUnixTimeSeconds(),
            AuthTime = claims.AuthTimeEpoch,
            DelegatedScopes = claims.DelegatedScopes.ToArray(),
            TenantTier = claims.TenantTier,
            ImpersonatorId = claims.ImpersonatorId,
            CustomClaims = custom
        };

        var payloadJson = JsonSerializer.SerializeToUtf8Bytes(payload);
        var signingInput = $"{Base64UrlEncode(headerJson)}.{Base64UrlEncode(payloadJson)}";
        var sigBytes = ComputeMac(Encoding.ASCII.GetBytes(signingInput));
        return $"{signingInput}.{Base64UrlEncode(sigBytes)}";
    }

    public VerifiedTokenEnvelope DecodeAndVerify(string compactToken)
    {
        if (string.IsNullOrWhiteSpace(compactToken))
        {
            throw new FederationAuthException("invalid_token_signature_error", "Compact token must not be empty.");
        }

        var parts = compactToken.Split('.');
        if (parts.Length != 3)
        {
            throw new FederationAuthException("invalid_token_signature_error", "Malformed compact token segments.");
        }

        byte[] headerBytes;
        byte[] payloadBytes;
        byte[] providedSig;
        try
        {
            headerBytes = Base64UrlDecode(parts[0]);
            payloadBytes = Base64UrlDecode(parts[1]);
            providedSig = Base64UrlDecode(parts[2]);
        }
        catch (Exception ex)
        {
            throw new FederationAuthException("invalid_token_signature_error", "Invalid base64url segment.", ex);
        }

        var header = JsonSerializer.Deserialize<WireHeader>(headerBytes);
        if (header is null || !string.Equals(header.Alg, "HS256", StringComparison.Ordinal))
        {
            throw new FederationAuthException("invalid_token_signature_error", "Unsupported token signing algorithm.");
        }

        var signingInputBytes = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
        var expectedSig = ComputeMac(signingInputBytes);
        if (!CryptographicOperations.FixedTimeEquals(expectedSig, providedSig))
        {
            throw new FederationAuthException("invalid_token_signature_error", "Token HMAC verification failed.");
        }

        var wire = JsonSerializer.Deserialize<WirePayload>(payloadBytes)
            ?? throw new FederationAuthException("invalid_token_signature_error", "Invalid token payload JSON.");

        var claims = new PrincipalClaimSet
        {
            Subject = wire.Sub,
            Role = wire.Role,
            TenantId = wire.Tid,
            DelegatedScopes = wire.DelegatedScopes ?? [],
            TenantTier = wire.TenantTier,
            ImpersonatorId = wire.ImpersonatorId,
            AuthTimeEpoch = wire.AuthTime,
            CustomAttributes = wire.CustomClaims ?? new Dictionary<string, string>(StringComparer.Ordinal)
        };

        return new VerifiedTokenEnvelope(
            FamilyId: wire.Fid,
            Generation: wire.Gen,
            IssuedAtUtc: DateTimeOffset.FromUnixTimeSeconds(wire.Iat),
            ExpiresAtUtc: DateTimeOffset.FromUnixTimeSeconds(wire.Exp),
            Claims: claims);
    }

    private byte[] ComputeMac(byte[] data)
    {
        using var hmac = new HMACSHA256(_secretBytes);
        return hmac.ComputeHash(data);
    }

    private static string Base64UrlEncode(byte[] input)
    {
        return Convert.ToBase64String(input)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2:
                padded += "==";
                break;
            case 3:
                padded += "=";
                break;
            case 0:
                break;
            default:
                throw new FormatException("Illegal base64url length.");
        }

        return Convert.FromBase64String(padded);
    }
}
