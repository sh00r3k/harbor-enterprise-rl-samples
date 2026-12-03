namespace DocumentVault.Domain;

public enum NodeKind
{
    Folder = 1,
    Document = 2
}

public enum PermissionEffect
{
    Allow = 1,
    Deny = 2
}

public enum PrincipalKind
{
    User = 1,
    RoleMnemonic = 2
}

[Flags]
public enum PermissionMask
{
    None = 0,
    Read = 1 << 0,
    Write = 1 << 1,
    Share = 1 << 2,
    Delete = 1 << 3,
    Full = Read | Write | Share | Delete
}

public sealed record VaultAccessRule(
    PrincipalKind PrincipalKind,
    string PrincipalKey,
    PermissionEffect Effect,
    PermissionMask Permissions,
    bool EnforceDenyDownstream = false)
{
    public static VaultAccessRule AllowUser(int userId, PermissionMask permissions) =>
        new(PrincipalKind.User, userId.ToString(), PermissionEffect.Allow, permissions, false);

    public static VaultAccessRule DenyUser(int userId, PermissionMask permissions, bool enforceDownstream = false) =>
        new(PrincipalKind.User, userId.ToString(), PermissionEffect.Deny, permissions, enforceDownstream);

    public static VaultAccessRule AllowRole(string roleMnemonic, PermissionMask permissions) =>
        new(PrincipalKind.RoleMnemonic, roleMnemonic, PermissionEffect.Allow, permissions, false);

    public static VaultAccessRule DenyRole(string roleMnemonic, PermissionMask permissions, bool enforceDownstream = false) =>
        new(PrincipalKind.RoleMnemonic, roleMnemonic, PermissionEffect.Deny, permissions, enforceDownstream);
}

public sealed class VaultNode
{
    public required Guid NodeId { get; init; }
    public Guid? ParentId { get; set; }
    public required string Name { get; init; }
    public required NodeKind Kind { get; init; }
    public required int OwnerId { get; init; }
    public bool IsPublic { get; set; }
    public DateTimeOffset CreatedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<VaultAccessRule> AclEntries { get; set; } = [];
}

public sealed record NodeMetadataDto(
    Guid NodeId,
    Guid? ParentId,
    string Name,
    NodeKind Kind,
    int OwnerId,
    bool IsPublic,
    string FullPath,
    PermissionMask CallerEffectivePermissions);

public sealed record RoleDefinition(
    Guid RoleId,
    string Mnemonic,
    string DisplayName,
    IReadOnlySet<int> MemberUserIds);
