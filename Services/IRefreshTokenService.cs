using LoginAPI.Models;

namespace LoginAPI.Services;

/// <summary>
/// Interface for refresh token management.
/// Handles token generation, validation, rotation, and revocation.
/// </summary>
public interface IRefreshTokenService
{
    /// <summary>
    /// Generates a new refresh token for a user and device.
    /// Returns the plain token (to be sent to client) and stores the hash in the database.
    /// </summary>
    /// <param name="userId">User ID</param>
    /// <param name="deviceId">Device ID</param>
    /// <param name="isPersistent">Whether this is a persistent session (30-day expiry)</param>
    /// <returns>Plain refresh token string (must be sent to client immediately)</returns>
    Task<string> GenerateRefreshTokenAsync(Guid userId, Guid deviceId, bool isPersistent);

    /// <summary>
    /// Validates a refresh token and returns the associated user and device.
    /// Checks expiration, revocation, and rotation status.
    /// </summary>
    /// <param name="token">Plain refresh token from client</param>
    /// <returns>Tuple of (User, Device) if valid, null if invalid</returns>
    Task<(User user, AuthDevice device)?> ValidateRefreshTokenAsync(string token);

    /// <summary>
    /// Rotates a refresh token - invalidates old token and creates new one.
    /// Implements token rotation security: each token can only be used once.
    /// </summary>
    /// <param name="oldToken">Old refresh token being rotated</param>
    /// <param name="userId">User ID (verified from old token)</param>
    /// <param name="deviceId">Device ID (verified from old token)</param>
    /// <param name="isPersistent">Whether new token should be persistent</param>
    /// <returns>New refresh token string</returns>
    Task<string> RotateRefreshTokenAsync(string oldToken, Guid userId, Guid deviceId, bool isPersistent);

    /// <summary>
    /// Revokes a refresh token (marks it as revoked).
    /// Used during logout or device revocation.
    /// </summary>
    /// <param name="token">Refresh token to revoke</param>
    Task RevokeTokenAsync(string token);

    /// <summary>
    /// Revokes all refresh tokens for a specific device.
    /// Used when revoking a device.
    /// </summary>
    /// <param name="deviceId">Device ID</param>
    Task RevokeDeviceTokensAsync(Guid deviceId);

    /// <summary>
    /// Revokes all refresh tokens for a user.
    /// Used when signing out of all devices.
    /// </summary>
    /// <param name="userId">User ID</param>
    Task RevokeUserTokensAsync(Guid userId);
}

