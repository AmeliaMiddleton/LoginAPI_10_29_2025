using System.ComponentModel.DataAnnotations;

namespace LoginAPI.Models.DTOs;

/// <summary>
/// Request model for the login endpoint.
/// Contains user credentials and optional persistent session settings.
/// </summary>
public class LoginRequest
{
    /// <summary>
    /// User's email address (username)
    /// </summary>
    [Required(ErrorMessage = "Email is required")]
    [EmailAddress(ErrorMessage = "Invalid email format")]
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// User's password (plain text - will be verified against hash)
    /// </summary>
    [Required(ErrorMessage = "Password is required")]
    [MinLength(14, ErrorMessage = "Password must be at least 14 characters long")]
    public string Password { get; set; } = string.Empty;

    /// <summary>
    /// Whether to create a persistent session ("Keep me signed in")
    /// If true, stores refresh token in secure cookie that persists for 30 days
    /// </summary>
    public bool RememberMe { get; set; } = false;

    /// <summary>
    /// Optional user-defined label for this device (e.g., "Home PC", "Work Laptop")
    /// </summary>
    [MaxLength(100)]
    public string? DeviceLabel { get; set; }
}

