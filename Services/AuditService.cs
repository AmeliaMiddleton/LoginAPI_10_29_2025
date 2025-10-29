namespace LoginAPI.Services;

/// <summary>
/// Service for audit logging of security events.
/// Logs to standard .NET logging (can be configured to send to centralized store like ELK, Azure Log Analytics).
/// In production, logs should be signed with HMAC for tamper-evidence.
/// </summary>
public class AuditService : IAuditService
{
    private readonly ILogger<AuditService> _logger;

    public AuditService(ILogger<AuditService> logger)
    {
        _logger = logger;
    }

    /// <summary>
    /// Logs a user login event (successful or failed).
    /// Includes user ID, IP address, user agent, and success status.
    /// </summary>
    public Task LogLoginAsync(Guid userId, string? ipAddress, string? userAgent, bool success)
    {
        if (success)
        {
            _logger.LogInformation(
                "[AUDIT] Login SUCCESS - UserId: {UserId}, IP: {IpAddress}, UserAgent: {UserAgent}",
                userId, ipAddress, userAgent);
        }
        else
        {
            _logger.LogWarning(
                "[AUDIT] Login FAILED - UserId: {UserId}, IP: {IpAddress}, UserAgent: {UserAgent}",
                userId, ipAddress, userAgent);
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Logs a token refresh event.
    /// Tracks when users refresh their access tokens.
    /// </summary>
    public Task LogTokenRefreshAsync(Guid userId, Guid deviceId, string? ipAddress)
    {
        _logger.LogInformation(
            "[AUDIT] Token Refresh - UserId: {UserId}, DeviceId: {DeviceId}, IP: {IpAddress}",
            userId, deviceId, ipAddress);

        return Task.CompletedTask;
    }

    /// <summary>
    /// Logs a revocation event (device or token revocation).
    /// </summary>
    public Task LogRevocationAsync(Guid userId, Guid? deviceId, string reason)
    {
        if (deviceId.HasValue)
        {
            _logger.LogInformation(
                "[AUDIT] Revocation - UserId: {UserId}, DeviceId: {DeviceId}, Reason: {Reason}",
                userId, deviceId, reason);
        }
        else
        {
            _logger.LogInformation(
                "[AUDIT] Revocation - UserId: {UserId}, Reason: {Reason} (all devices)",
                userId, reason);
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Logs an account lockout event.
    /// Triggered when too many failed login attempts occur.
    /// </summary>
    public Task LogLockoutAsync(string email, string? ipAddress)
    {
        _logger.LogWarning(
            "[AUDIT] Account Lockout - Email: {Email}, IP: {IpAddress}",
            email, ipAddress);

        return Task.CompletedTask;
    }
}

