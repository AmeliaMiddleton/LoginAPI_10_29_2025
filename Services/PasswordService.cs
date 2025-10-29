using BCrypt.Net;

namespace LoginAPI.Services;

/// <summary>
/// Service for password hashing and verification using BCrypt.
/// BCrypt is a secure password hashing algorithm that:
/// - Automatically generates a unique salt for each password
/// - Uses an adaptive work factor (cost) to slow down brute-force attacks
/// - Work factor 12 means 2^12 = 4,096 iterations
/// </summary>
public class PasswordService : IPasswordService
{
    // BCrypt work factor (cost) - higher is more secure but slower
    // Factor 12 means 2^12 = 4,096 iterations of the hashing algorithm
    // This provides good security while maintaining acceptable performance
    private const int WorkFactor = 12;

    /// <summary>
    /// Hashes a plain text password using BCrypt with work factor 12.
    /// The hash includes the salt, so you only need to store one string.
    /// </summary>
    public string HashPassword(string password)
    {
        // BCrypt.HashPassword automatically generates a salt and includes it in the output
        // Format: $2a$12$[22-char-salt][31-char-hash]
        return BCrypt.Net.BCrypt.HashPassword(password, WorkFactor);
    }

    /// <summary>
    /// Verifies a plain text password against a BCrypt hash.
    /// BCrypt automatically extracts the salt from the hash and uses it for verification.
    /// </summary>
    public bool VerifyPassword(string password, string hash)
    {
        // BCrypt.Verify compares the password with the stored hash
        // It extracts the salt from the hash automatically
        try
        {
            return BCrypt.Net.BCrypt.Verify(password, hash);
        }
        catch
        {
            // If hash format is invalid, return false
            return false;
        }
    }
}

