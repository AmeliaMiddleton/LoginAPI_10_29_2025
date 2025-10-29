namespace LoginAPI.Models.DTOs;

/// <summary>
/// Response model for authentication endpoints (login, refresh).
/// Contains the access token and user information.
/// Note: Refresh token is sent as a secure HttpOnly cookie, not in JSON.
/// </summary>
public class AuthResponse
{
    /// <summary>
    /// JWT access token (short-lived, 15 minutes)
    /// Frontend should include this in Authorization header for authenticated requests
    /// </summary>
    public string AccessToken { get; set; } = string.Empty;

    /// <summary>
    /// Type of token (always "Bearer" for JWT)
    /// </summary>
    public string TokenType { get; set; } = "Bearer";

    /// <summary>
    /// Number of seconds until the access token expires
    /// Frontend can use this to know when to refresh
    /// </summary>
    public int ExpiresIn { get; set; }

    /// <summary>
    /// Basic user information
    /// </summary>
    public UserInfo User { get; set; } = null!;
}

/// <summary>
/// Basic user information returned in authentication responses
/// </summary>
public class UserInfo
{
    public Guid Id { get; set; }
    public string Email { get; set; } = string.Empty;
    public string? DisplayName { get; set; }
}

