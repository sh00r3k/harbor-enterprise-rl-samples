using DocumentVault.Domain;

namespace DocumentVault.Infrastructure;

public sealed record PathResolutionResult(
    VaultNode? TargetNode,
    VaultNode? DeepestExistingAncestor,
    int MatchedDepth,
    int TotalSegments);

public sealed class VaultTreeRepository
{
    private readonly Lock _sync = new();
    private readonly Dictionary<Guid, VaultNode> _nodes = new();

    public void UpsertNode(VaultNode node)
    {
        ArgumentNullException.ThrowIfNull(node);
        if (string.IsNullOrWhiteSpace(node.Name) || node.Name.Contains('/'))
        {
            throw new ArgumentException("Node name must be non-empty and must not contain '/'.", nameof(node));
        }

        lock (_sync)
        {
            if (node.ParentId.HasValue)
            {
                if (node.ParentId.Value == node.NodeId)
                {
                    throw VaultAccessException.InvalidHierarchy("A node cannot be its own parent.");
                }

                if (!_nodes.TryGetValue(node.ParentId.Value, out var parent))
                {
                    throw VaultAccessException.InvalidHierarchy(
                        $"Parent node {node.ParentId.Value} does not exist.");
                }

                if (parent.Kind != NodeKind.Folder)
                {
                    throw VaultAccessException.InvalidHierarchy(
                        $"Parent node {parent.NodeId} is a document and cannot contain child nodes.");
                }

                EnsureNoCycleUnsafe(node.NodeId, node.ParentId.Value);
            }

            _nodes[node.NodeId] = CloneNode(node);
        }
    }

    public VaultNode? FindNode(Guid nodeId)
    {
        lock (_sync)
        {
            return _nodes.TryGetValue(nodeId, out var node) ? CloneNode(node) : null;
        }
    }

    public IReadOnlyList<VaultNode> GetAncestorChain(Guid nodeId)
    {
        lock (_sync)
        {
            if (!_nodes.TryGetValue(nodeId, out var current))
            {
                throw VaultAccessException.NodeNotFound($"Node {nodeId} was not found.");
            }

            var chain = new List<VaultNode>();
            var visited = new HashSet<Guid>();
            VaultNode? cursor = current;

            while (cursor is not null)
            {
                if (!visited.Add(cursor.NodeId))
                {
                    throw VaultAccessException.InvalidHierarchy(
                        $"Cycle detected while resolving ancestors for {nodeId}.");
                }

                chain.Add(CloneNode(cursor));

                if (!cursor.ParentId.HasValue)
                {
                    break;
                }

                if (!_nodes.TryGetValue(cursor.ParentId.Value, out cursor))
                {
                    throw VaultAccessException.InvalidHierarchy(
                        $"Broken parent link from node {chain[^1].NodeId} to missing parent.");
                }
            }

            chain.Reverse();
            return chain;
        }
    }

    public string BuildFullPath(Guid nodeId)
    {
        var chain = GetAncestorChain(nodeId);
        return "/" + string.Join('/', chain.Select(n => n.Name));
    }

    public PathResolutionResult ResolvePath(string vaultPath)
    {
        if (string.IsNullOrWhiteSpace(vaultPath))
        {
            throw new ArgumentException("Vault path must not be empty.", nameof(vaultPath));
        }

        var segments = vaultPath
            .Split('/', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        if (segments.Length == 0)
        {
            throw new ArgumentException("Vault path must contain at least one segment.", nameof(vaultPath));
        }

        lock (_sync)
        {
            VaultNode? current = null;
            for (var idx = 0; idx < segments.Length; idx++)
            {
                var segment = segments[idx];
                var parentId = current?.NodeId;
                var match = _nodes.Values.FirstOrDefault(n =>
                    n.ParentId == parentId &&
                    string.Equals(n.Name, segment, StringComparison.OrdinalIgnoreCase));

                if (match is null)
                {
                    return new PathResolutionResult(
                        TargetNode: null,
                        DeepestExistingAncestor: current is null ? null : CloneNode(current),
                        MatchedDepth: idx,
                        TotalSegments: segments.Length);
                }

                current = match;
            }

            VaultNode? parentAncestor = null;
            if (current!.ParentId.HasValue && _nodes.TryGetValue(current.ParentId.Value, out var p))
            {
                parentAncestor = CloneNode(p);
            }

            return new PathResolutionResult(
                TargetNode: CloneNode(current),
                DeepestExistingAncestor: parentAncestor,
                MatchedDepth: segments.Length,
                TotalSegments: segments.Length);
        }
    }

    public IReadOnlySet<Guid> GetSubtreeNodeIds(Guid rootNodeId)
    {
        lock (_sync)
        {
            var result = new HashSet<Guid>();
            if (!_nodes.ContainsKey(rootNodeId))
            {
                return result;
            }

            var queue = new Queue<Guid>();
            queue.Enqueue(rootNodeId);
            result.Add(rootNodeId);

            while (queue.Count > 0)
            {
                var currentId = queue.Dequeue();
                foreach (var candidate in _nodes.Values)
                {
                    if (candidate.ParentId == currentId && result.Add(candidate.NodeId))
                    {
                        queue.Enqueue(candidate.NodeId);
                    }
                }
            }

            return result;
        }
    }

    public IReadOnlyList<Guid> FindNodeIdsReferencingRole(string roleMnemonic)
    {
        if (string.IsNullOrWhiteSpace(roleMnemonic))
        {
            return [];
        }

        lock (_sync)
        {
            var matches = new List<Guid>();
            foreach (var node in _nodes.Values)
            {
                var referencesRole = node.AclEntries.Any(e =>
                    e.PrincipalKind == PrincipalKind.RoleMnemonic &&
                    string.Equals(e.PrincipalKey, roleMnemonic.Trim(), StringComparison.OrdinalIgnoreCase));
                if (referencesRole)
                {
                    matches.Add(node.NodeId);
                }
            }
            return matches;
        }
    }

    public void SetNodeAcl(Guid nodeId, IReadOnlyList<VaultAccessRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        lock (_sync)
        {
            if (!_nodes.TryGetValue(nodeId, out var node))
            {
                throw VaultAccessException.NodeNotFound($"Node {nodeId} was not found.");
            }
            node.AclEntries = rules.ToArray();
        }
    }

    public void SetNodePublic(Guid nodeId, bool isPublic)
    {
        lock (_sync)
        {
            if (!_nodes.TryGetValue(nodeId, out var node))
            {
                throw VaultAccessException.NodeNotFound($"Node {nodeId} was not found.");
            }
            node.IsPublic = isPublic;
        }
    }

    private void EnsureNoCycleUnsafe(Guid movingNodeId, Guid proposedParentId)
    {
        Guid? cursor = proposedParentId;
        var seen = new HashSet<Guid> { movingNodeId };
        while (cursor.HasValue)
        {
            if (!seen.Add(cursor.Value))
            {
                throw VaultAccessException.InvalidHierarchy(
                    $"Assigning parent {proposedParentId} to {movingNodeId} creates a cycle.");
            }

            cursor = _nodes.TryGetValue(cursor.Value, out var node) ? node.ParentId : null;
        }
    }

    private static VaultNode CloneNode(VaultNode src) =>
        new()
        {
            NodeId = src.NodeId,
            ParentId = src.ParentId,
            Name = src.Name,
            Kind = src.Kind,
            OwnerId = src.OwnerId,
            IsPublic = src.IsPublic,
            CreatedAtUtc = src.CreatedAtUtc,
            AclEntries = src.AclEntries.ToArray()
        };
}
