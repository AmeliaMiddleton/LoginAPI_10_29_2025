using System.ComponentModel.DataAnnotations;

namespace LoginAPI.Models.DTOs;

/// <summary>
/// Request model for the signup endpoint.
/// Used to register a new user account.
/// </summary>
public class SignupRequest
{
    /// <summary>
    /// User's email address (will be used as username)
    /// </summary>
    [Required(ErrorMessage = "Email is required")]
    [EmailAddress(ErrorMessage = "Invalid email format")]
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// User's password - must be at least 14 characters
    /// Prefer passphrases over complex passwords
    /// </summary>
    [Required(ErrorMessage = "Password is required")]
    [MinLength(14, ErrorMessage = "Password must be at least 14 characters long")]
    public string Password { get; set; } = string.Empty;

    /// <summary>
    /// Confirmation of the password (should match Password)
    /// </summary>
    [Required(ErrorMessage = "Password confirmation is required")]
    [Compare(nameof(Password), ErrorMessage = "Passwords do not match")]
    public string ConfirmPassword { get; set; } = string.Empty;

    /// <summary>
    /// Optional display name for the user
    /// </summary>
    [MaxLength(100)]
    public string? DisplayName { get; set; }
}

