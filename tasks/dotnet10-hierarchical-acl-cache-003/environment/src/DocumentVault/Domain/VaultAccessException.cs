namespace DocumentVault.Domain;

public sealed class VaultAccessException : Exception
{
    public string ErrorCode { get; }

    public VaultAccessException(string errorCode, string message)
        : base(message)
    {
        if (string.IsNullOrWhiteSpace(errorCode))
        {
            throw new ArgumentException("Error code must not be empty.", nameof(errorCode));
        }
        ErrorCode = errorCode;
    }

    public static VaultAccessException PermissionDenied(string detail) =>
        new("permission_denied_error", detail);

    public static VaultAccessException NodeNotFound(string detail) =>
        new("node_not_found_error", detail);

    public static VaultAccessException InvalidHierarchy(string detail) =>
        new("invalid_hierarchy_error", detail);

    public static VaultAccessException RoleNotFound(string detail) =>
        new("role_not_found_error", detail);

    public static VaultAccessException UnauthenticatedCaller() =>
        new("unauthenticated_caller_error", "An authenticated caller principal is required.");
}
