using DocumentVault.Caching;
using DocumentVault.Context;
using DocumentVault.Domain;
using DocumentVault.Infrastructure;

namespace DocumentVault.Services;

public sealed class DocumentVaultService
{
    private readonly VaultTreeRepository _repository;
    private readonly IRoleDirectory _roleDirectory;
    private readonly IEffectivePermissionCache _cache;
    private readonly PermissionEvaluator _evaluator;
    private readonly IVaultCallerContext _callerContext;

    public DocumentVaultService(
        VaultTreeRepository repository,
        IRoleDirectory roleDirectory,
        IEffectivePermissionCache cache,
        PermissionEvaluator evaluator,
        IVaultCallerContext callerContext)
    {
        _repository = repository;
        _roleDirectory = roleDirectory;
        _cache = cache;
        _evaluator = evaluator;
        _callerContext = callerContext;
    }

    public void CheckPermission(Guid nodeId, PermissionMask required, Guid? parentFolderId = null)
    {
        var callerId = _callerContext.RequireCallerId();

        var node = _repository.FindNode(nodeId)
            ?? throw VaultAccessException.NodeNotFound($"Vault node {nodeId} was not found.");

        if (parentFolderId.HasValue && node.ParentId != parentFolderId.Value)
        {
            throw VaultAccessException.NodeNotFound(
                $"Node {nodeId} does not exist inside folder {parentFolderId.Value}.");
        }

        var effective = _evaluator.EvaluateEffectivePermissions(callerId, nodeId);
        var needed = required | PermissionMask.Read;

        if ((effective & needed) != needed)
        {
            throw VaultAccessException.PermissionDenied(
                $"User {callerId} lacks {needed} permission on node {nodeId}.");
        }
    }

    public NodeMetadataDto GetNodeMetadata(Guid nodeId, Guid? parentFolderId = null)
    {
        var callerId = _callerContext.RequireCallerId();

        var node = _repository.FindNode(nodeId)
            ?? throw VaultAccessException.NodeNotFound($"Vault node {nodeId} was not found.");

        if (parentFolderId.HasValue && node.ParentId != parentFolderId.Value)
        {
            throw VaultAccessException.NodeNotFound(
                $"Node {nodeId} was not found under folder {parentFolderId.Value}.");
        }

        var effective = _evaluator.EvaluateEffectivePermissions(callerId, nodeId);
        if (effective == PermissionMask.None && !node.IsPublic)
        {
            throw VaultAccessException.NodeNotFound($"Vault node {nodeId} was not found.");
        }

        if ((effective & PermissionMask.Read) == 0)
        {
            throw VaultAccessException.PermissionDenied(
                $"User {callerId} does not have Read permission on node {nodeId}.");
        }

        var fullPath = _repository.BuildFullPath(node.NodeId);
        return new NodeMetadataDto(
            NodeId: node.NodeId,
            ParentId: node.ParentId,
            Name: node.Name,
            Kind: node.Kind,
            OwnerId: node.OwnerId,
            IsPublic: node.IsPublic,
            FullPath: fullPath,
            CallerEffectivePermissions: effective);
    }

    public void CheckPermissionByPath(string vaultPath, PermissionMask required)
    {
        var callerId = _callerContext.RequireCallerId();
        var resolution = _repository.ResolvePath(vaultPath);

        if (resolution.TargetNode is null)
        {
            throw VaultAccessException.NodeNotFound($"Path '{vaultPath}' does not exist.");
        }

        var effective = _evaluator.EvaluateEffectivePermissions(callerId, resolution.TargetNode.NodeId);
        var needed = required | PermissionMask.Read;

        if ((effective & needed) != needed)
        {
            throw VaultAccessException.PermissionDenied(
                $"User {callerId} lacks {needed} permission on '{vaultPath}'.");
        }
    }

    public NodeMetadataDto GetNodeMetadataByPath(string vaultPath)
    {
        var callerId = _callerContext.RequireCallerId();
        var resolution = _repository.ResolvePath(vaultPath);

        if (resolution.TargetNode is null)
        {
            throw VaultAccessException.NodeNotFound($"Path '{vaultPath}' does not exist.");
        }

        var effective = _evaluator.EvaluateEffectivePermissions(callerId, resolution.TargetNode.NodeId);
        if ((effective & PermissionMask.Read) == 0)
        {
            throw VaultAccessException.PermissionDenied(
                $"User {callerId} does not have Read permission on '{vaultPath}'.");
        }

        var fullPath = _repository.BuildFullPath(resolution.TargetNode.NodeId);
        return new NodeMetadataDto(
            NodeId: resolution.TargetNode.NodeId,
            ParentId: resolution.TargetNode.ParentId,
            Name: resolution.TargetNode.Name,
            Kind: resolution.TargetNode.Kind,
            OwnerId: resolution.TargetNode.OwnerId,
            IsPublic: resolution.TargetNode.IsPublic,
            FullPath: fullPath,
            CallerEffectivePermissions: effective);
    }

    public void AdminSetNodeAcl(Guid nodeId, IReadOnlyList<VaultAccessRule> rules)
    {
        _repository.SetNodeAcl(nodeId, rules);
        _cache.InvalidateNode(nodeId);
    }

    public void UpdateNodeAcl(Guid nodeId, IReadOnlyList<VaultAccessRule> rules)
    {
        CheckPermission(nodeId, PermissionMask.Share);
        _repository.SetNodeAcl(nodeId, rules);
        _cache.InvalidateNode(nodeId);
    }

    public void SetNodePublic(Guid nodeId, bool isPublic)
    {
        CheckPermission(nodeId, PermissionMask.Share);
        _repository.SetNodePublic(nodeId, isPublic);
        _cache.InvalidateNode(nodeId);
    }

    public RoleDefinition UpsertRole(string roleMnemonic, string displayName, IEnumerable<int> memberUserIds)
    {
        var role = _roleDirectory.UpsertRole(roleMnemonic, displayName, memberUserIds);
        _cache.InvalidateRoleMnemonic(role.RoleId.ToString());
        return role;
    }

    public RoleDefinition UpdateRoleMembership(string roleMnemonic, IEnumerable<int> memberUserIds)
    {
        var role = _roleDirectory.UpdateRoleMembersByMnemonic(roleMnemonic, memberUserIds, out _);
        _cache.InvalidateRoleMnemonic(role.RoleId.ToString());
        return role;
    }
}
