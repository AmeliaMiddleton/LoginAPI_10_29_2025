using System.Security.Claims;
using LoginAPI.Models;

namespace LoginAPI.Services;

/// <summary>
/// Interface for JWT token generation and validation.
/// Handles RS256 signing and token creation with proper claims.
/// </summary>
public interface IJwtService
{
    /// <summary>
    /// Generates a JWT access token for a user.
    /// Token is signed with RS256 and includes user claims.
    /// </summary>
    /// <param name="user">The user to generate a token for</param>
    /// <param name="deviceId">Optional device ID for device-specific claims</param>
    /// <returns>The signed JWT access token as a string</returns>
    string GenerateAccessToken(User user, Guid? deviceId = null);

    /// <summary>
    /// Validates a JWT access token and extracts claims.
    /// Verifies signature, expiration, and issuer/audience.
    /// </summary>
    /// <param name="token">The JWT token to validate</param>
    /// <returns>Claims principal if valid, null if invalid</returns>
    ClaimsPrincipal? ValidateToken(string token);

    /// <summary>
    /// Generates a unique JWT ID (jti) claim for replay prevention.
    /// Each token gets a unique identifier that can be tracked.
    /// </summary>
    /// <returns>A unique GUID string</returns>
    string GenerateJti();
}

