using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace LoginAPI.Models;

/// <summary>
/// Represents a refresh token used to obtain new access tokens.
/// Tokens are opaque (random strings) and stored as hashes in the database.
/// Implements token rotation - old tokens are invalidated when used.
/// </summary>
public class AuthRefreshToken
{
    /// <summary>
    /// Unique identifier for this refresh token (GUID)
    /// </summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>
    /// Foreign key to the user who owns this token
    /// </summary>
    [Required]
    public Guid UserId { get; set; }

    /// <summary>
    /// Foreign key to the device this token is associated with
    /// </summary>
    [Required]
    public Guid DeviceId { get; set; }

    /// <summary>
    /// BCrypt hash of the opaque refresh token value
    /// The actual token value is only sent once and never stored in plain text
    /// </summary>
    [Required]
    [MaxLength(100)]
    public string TokenHash { get; set; } = string.Empty;

    /// <summary>
    /// Expiration timestamp for this token (UTC)
    /// Persistent tokens expire after 30 days
    /// </summary>
    public DateTime ExpiresUtc { get; set; }

    /// <summary>
    /// Timestamp when this token was revoked (UTC)
    /// Null if the token is still active
    /// </summary>
    public DateTime? RevokedUtc { get; set; }

    /// <summary>
    /// Reference to the new token that replaced this one during rotation
    /// If not null, this token has been rotated and is invalid
    /// </summary>
    public Guid? ReplacedBy { get; set; }

    /// <summary>
    /// Timestamp when this token was created (UTC)
    /// </summary>
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Timestamp of the last time this token was used to refresh (UTC)
    /// </summary>
    public DateTime? LastUsedUtc { get; set; }

    /// <summary>
    /// IP address used when this token was last refreshed
    /// </summary>
    [MaxLength(45)]
    public string? IpLast { get; set; }

    /// <summary>
    /// User-Agent header from the last refresh request
    /// </summary>
    [MaxLength(500)]
    public string? UaLast { get; set; }

    // Navigation properties for Entity Framework
    /// <summary>
    /// Reference to the user who owns this token
    /// </summary>
    [ForeignKey(nameof(UserId))]
    public virtual User User { get; set; } = null!;

    /// <summary>
    /// Reference to the device this token is associated with
    /// </summary>
    [ForeignKey(nameof(DeviceId))]
    public virtual AuthDevice Device { get; set; } = null!;
}

