namespace LoginAPI.Services;

/// <summary>
/// Interface for password hashing and verification.
/// Uses BCrypt with a work factor of at least 12 for secure password storage.
/// </summary>
public interface IPasswordService
{
    /// <summary>
    /// Hashes a plain text password using BCrypt.
    /// Automatically generates a random salt and uses work factor 12.
    /// </summary>
    /// <param name="password">Plain text password to hash</param>
    /// <returns>BCrypt hash string (includes salt)</returns>
    string HashPassword(string password);

    /// <summary>
    /// Verifies a plain text password against a BCrypt hash.
    /// </summary>
    /// <param name="password">Plain text password to verify</param>
    /// <param name="hash">BCrypt hash to compare against</param>
    /// <returns>True if password matches, false otherwise</returns>
    bool VerifyPassword(string password, string hash);
}

