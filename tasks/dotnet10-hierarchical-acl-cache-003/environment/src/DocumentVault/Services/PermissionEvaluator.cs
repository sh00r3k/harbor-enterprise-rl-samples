using DocumentVault.Caching;
using DocumentVault.Domain;
using DocumentVault.Infrastructure;

namespace DocumentVault.Services;

public sealed class PermissionEvaluator
{
    private readonly VaultTreeRepository _repository;
    private readonly IRoleDirectory _roleDirectory;
    private readonly IEffectivePermissionCache _cache;

    public PermissionEvaluator(
        VaultTreeRepository repository,
        IRoleDirectory roleDirectory,
        IEffectivePermissionCache cache)
    {
        _repository = repository;
        _roleDirectory = roleDirectory;
        _cache = cache;
    }

    public PermissionMask EvaluateEffectivePermissions(int userId, Guid nodeId)
    {
        if (userId <= 0)
        {
            throw VaultAccessException.UnauthenticatedCaller();
        }

        if (_cache.TryGet(userId, nodeId, out var cached))
        {
            return cached;
        }

        var targetNode = _repository.FindNode(nodeId)
            ?? throw VaultAccessException.NodeNotFound($"Node {nodeId} does not exist.");

        if (targetNode.OwnerId == userId)
        {
            _cache.Store(userId, nodeId, PermissionMask.Full);
            return PermissionMask.Full;
        }

        var userRoles = _roleDirectory.GetUserRoleMnemonics(userId);
        var effective = PermissionMask.None;

        if (targetNode.ParentId.HasValue)
        {
            var immediateParent = _repository.FindNode(targetNode.ParentId.Value);
            if (immediateParent is not null)
            {
                effective = ApplyNodeRules(immediateParent, userId, userRoles, effective);
            }
        }

        effective = ApplyNodeRules(targetNode, userId, userRoles, effective);

        var directRoles = targetNode.AclEntries
            .Where(e => e.PrincipalKind == PrincipalKind.RoleMnemonic)
            .Select(e => e.PrincipalKey)
            .ToArray();

        _cache.Store(userId, nodeId, effective, directRoles);
        return effective;
    }

    private static PermissionMask ApplyNodeRules(
        VaultNode node,
        int userId,
        IReadOnlySet<string> userRoles,
        PermissionMask inherited)
    {
        var current = inherited;
        if (node.IsPublic)
        {
            current |= PermissionMask.Read;
        }

        var userKey = userId.ToString();
        foreach (var entry in node.AclEntries.Where(e => e.PrincipalKind == PrincipalKind.User && e.PrincipalKey == userKey))
        {
            if (entry.Effect == PermissionEffect.Allow)
            {
                current |= entry.Permissions;
            }
            else
            {
                current &= ~entry.Permissions;
            }
        }

        foreach (var entry in node.AclEntries.Where(e => e.PrincipalKind == PrincipalKind.RoleMnemonic))
        {
            if (!userRoles.Contains(entry.PrincipalKey))
            {
                continue;
            }

            if (entry.Effect == PermissionEffect.Deny)
            {
                current &= ~entry.Permissions;
            }
            else
            {
                current |= entry.Permissions;
            }
        }

        return current;
    }
}
