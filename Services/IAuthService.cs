using LoginAPI.Models;
using LoginAPI.Models.DTOs;

namespace LoginAPI.Services;

/// <summary>
/// Interface for authentication operations (login, signup, logout).
/// </summary>
public interface IAuthService
{
    /// <summary>
    /// Registers a new user account.
    /// Validates email uniqueness and hashes password before storage.
    /// </summary>
    /// <param name="request">Signup request with email and password</param>
    /// <returns>Created user entity</returns>
    Task<User> SignupAsync(SignupRequest request);

    /// <summary>
    /// Authenticates a user and creates a session.
    /// Handles account lockout, password verification, and session creation.
    /// </summary>
    /// <param name="request">Login request with credentials</param>
    /// <param name="ipAddress">Client IP address for logging</param>
    /// <param name="userAgent">Client user agent string</param>
    /// <returns>Auth response with access token and user info, or null if login failed</returns>
    Task<AuthResponse?> LoginAsync(LoginRequest request, string? ipAddress, string? userAgent);

    /// <summary>
    /// Gets current user information from JWT claims.
    /// </summary>
    /// <param name="userId">User ID from JWT claim</param>
    /// <returns>User entity or null if not found</returns>
    Task<User?> GetUserByIdAsync(Guid userId);
}

