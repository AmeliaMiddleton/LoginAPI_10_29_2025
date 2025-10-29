using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace LoginAPI.Models;

/// <summary>
/// Represents a trusted device that a user has logged in from.
/// Tracks device-specific information for persistent sessions ("Keep me signed in").
/// </summary>
public class AuthDevice
{
    /// <summary>
    /// Unique identifier for this device session (GUID)
    /// </summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>
    /// Foreign key to the user who owns this device
    /// </summary>
    [Required]
    public Guid UserId { get; set; }

    /// <summary>
    /// User-defined label for this device (e.g., "Home PC", "Work Laptop")
    /// </summary>
    [MaxLength(100)]
    public string? DeviceLabel { get; set; }

    /// <summary>
    /// Browser or application name from User-Agent header
    /// </summary>
    [MaxLength(500)]
    public string? UserAgent { get; set; }

    /// <summary>
    /// IP address from the first login on this device
    /// </summary>
    [MaxLength(45)] // IPv6 max length
    public string? IpFirst { get; set; }

    /// <summary>
    /// Most recent IP address used on this device
    /// </summary>
    [MaxLength(45)]
    public string? IpLast { get; set; }

    /// <summary>
    /// Date until which the device trust persists (for persistent sessions)
    /// If null, session expires when browser closes (non-persistent)
    /// </summary>
    public DateTime? TrustedUntilUtc { get; set; }

    /// <summary>
    /// Timestamp when this device was first registered (UTC)
    /// </summary>
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Timestamp of the last activity on this device (UTC)
    /// </summary>
    public DateTime? LastUsedUtc { get; set; }

    /// <summary>
    /// Whether this device has been revoked by the user or system
    /// Revoked devices cannot be used for authentication
    /// </summary>
    public bool IsRevoked { get; set; } = false;

    // Navigation property for Entity Framework
    /// <summary>
    /// Reference to the user who owns this device
    /// </summary>
    [ForeignKey(nameof(UserId))]
    public virtual User User { get; set; } = null!;

    /// <summary>
    /// Collection of refresh tokens associated with this device
    /// </summary>
    public virtual ICollection<AuthRefreshToken> RefreshTokens { get; set; } = new List<AuthRefreshToken>();
}

