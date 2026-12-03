namespace FederationAuth.Domain;

public sealed class FederationAuthException : Exception
{
    public string ErrorCode { get; }

    public FederationAuthException(string errorCode, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        if (string.IsNullOrWhiteSpace(errorCode))
        {
            throw new ArgumentException("ErrorCode must not be empty.", nameof(errorCode));
        }

        ErrorCode = errorCode;
    }
}
