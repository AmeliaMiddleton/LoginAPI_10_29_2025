namespace LoginAPI.Services;

/// <summary>
/// Interface for audit logging.
/// Logs security events like logins, token refreshes, revocations, and lockouts.
/// </summary>
public interface IAuditService
{
    /// <summary>
    /// Logs a user login event.
    /// </summary>
    Task LogLoginAsync(Guid userId, string? ipAddress, string? userAgent, bool success);

    /// <summary>
    /// Logs a token refresh event.
    /// </summary>
    Task LogTokenRefreshAsync(Guid userId, Guid deviceId, string? ipAddress);

    /// <summary>
    /// Logs a token/device revocation event.
    /// </summary>
    Task LogRevocationAsync(Guid userId, Guid? deviceId, string reason);

    /// <summary>
    /// Logs an account lockout event.
    /// </summary>
    Task LogLockoutAsync(string email, string? ipAddress);
}

