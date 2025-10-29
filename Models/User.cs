using System.ComponentModel.DataAnnotations;

namespace LoginAPI.Models;

/// <summary>
/// Represents a user account in the authentication system.
/// Stores user credentials and account status information.
/// </summary>
public class User
{
    /// <summary>
    /// Unique identifier for the user (GUID)
    /// </summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>
    /// User's email address - used as login username (must be unique)
    /// </summary>
    [Required]
    [EmailAddress]
    [MaxLength(254)] // Max email length per RFC 5321
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// BCrypt hashed password (never store plain text passwords)
    /// </summary>
    [Required]
    [MaxLength(100)] // BCrypt hash length
    public string PasswordHash { get; set; } = string.Empty;

    /// <summary>
    /// User's display name
    /// </summary>
    [MaxLength(100)]
    public string? DisplayName { get; set; }

    /// <summary>
    /// Account creation timestamp (UTC)
    /// </summary>
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Last successful login timestamp (UTC)
    /// </summary>
    public DateTime? LastLoginUtc { get; set; }

    /// <summary>
    /// Number of consecutive failed login attempts
    /// </summary>
    public int FailedLoginAttempts { get; set; } = 0;

    /// <summary>
    /// Timestamp when account was locked due to failed attempts (UTC)
    /// Lock expires after 10 minutes
    /// </summary>
    public DateTime? LockedUntilUtc { get; set; }

    /// <summary>
    /// Whether the account is active (can be deactivated without deletion)
    /// </summary>
    public bool IsActive { get; set; } = true;

    // Navigation properties for Entity Framework relationships
    /// <summary>
    /// Collection of devices linked to this user
    /// </summary>
    public virtual ICollection<AuthDevice> Devices { get; set; } = new List<AuthDevice>();

    /// <summary>
    /// Collection of refresh tokens for this user
    /// </summary>
    public virtual ICollection<AuthRefreshToken> RefreshTokens { get; set; } = new List<AuthRefreshToken>();
}

