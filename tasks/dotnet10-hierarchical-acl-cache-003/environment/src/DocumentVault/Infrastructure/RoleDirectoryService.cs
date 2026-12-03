using DocumentVault.Domain;

namespace DocumentVault.Infrastructure;

public interface IRoleDirectory
{
    RoleDefinition UpsertRole(string roleMnemonic, string displayName, IEnumerable<int> memberUserIds);
    RoleDefinition UpdateRoleMembersByMnemonic(string roleMnemonic, IEnumerable<int> memberUserIds, out IReadOnlySet<int> previousMembers);
    RoleDefinition? FindByMnemonic(string roleMnemonic);
    IReadOnlySet<string> GetUserRoleMnemonics(int userId);
}

public sealed class RoleDirectoryService : IRoleDirectory
{
    private readonly Lock _sync = new();
    private readonly Dictionary<string, RoleDefinition> _rolesByMnemonic = new(StringComparer.OrdinalIgnoreCase);

    public static string NormalizeMnemonic(string roleMnemonic)
    {
        if (string.IsNullOrWhiteSpace(roleMnemonic))
        {
            throw new ArgumentException("Role mnemonic must not be empty.", nameof(roleMnemonic));
        }
        return roleMnemonic.Trim().ToLowerInvariant();
    }

    public RoleDefinition UpsertRole(string roleMnemonic, string displayName, IEnumerable<int> memberUserIds)
    {
        ArgumentNullException.ThrowIfNull(memberUserIds);
        var normalized = NormalizeMnemonic(roleMnemonic);
        var members = memberUserIds.Where(id => id > 0).ToHashSet();

        lock (_sync)
        {
            var roleId = _rolesByMnemonic.TryGetValue(normalized, out var existing)
                ? existing.RoleId
                : Guid.NewGuid();

            var updated = new RoleDefinition(
                RoleId: roleId,
                Mnemonic: normalized,
                DisplayName: string.IsNullOrWhiteSpace(displayName) ? normalized : displayName.Trim(),
                MemberUserIds: members);

            _rolesByMnemonic[normalized] = updated;
            return updated;
        }
    }

    public RoleDefinition UpdateRoleMembersByMnemonic(
        string roleMnemonic,
        IEnumerable<int> memberUserIds,
        out IReadOnlySet<int> previousMembers)
    {
        ArgumentNullException.ThrowIfNull(memberUserIds);
        var normalized = NormalizeMnemonic(roleMnemonic);
        var nextMembers = memberUserIds.Where(id => id > 0).ToHashSet();

        lock (_sync)
        {
            if (!_rolesByMnemonic.TryGetValue(normalized, out var existing))
            {
                throw VaultAccessException.RoleNotFound(
                    $"Role with mnemonic '{roleMnemonic}' does not exist.");
            }

            previousMembers = existing.MemberUserIds.ToHashSet();
            var updated = existing with { MemberUserIds = nextMembers };
            _rolesByMnemonic[normalized] = updated;
            return updated;
        }
    }

    public RoleDefinition? FindByMnemonic(string roleMnemonic)
    {
        if (string.IsNullOrWhiteSpace(roleMnemonic))
        {
            return null;
        }

        lock (_sync)
        {
            return _rolesByMnemonic.TryGetValue(NormalizeMnemonic(roleMnemonic), out var role)
                ? role
                : null;
        }
    }

    public IReadOnlySet<string> GetUserRoleMnemonics(int userId)
    {
        if (userId <= 0)
        {
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }

        lock (_sync)
        {
            var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var role in _rolesByMnemonic.Values)
            {
                if (role.MemberUserIds.Contains(userId))
                {
                    result.Add(role.Mnemonic);
                }
            }
            return result;
        }
    }
}
