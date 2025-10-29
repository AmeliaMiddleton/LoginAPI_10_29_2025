using LoginAPI.Models;
using LoginAPI.Models.DTOs;

namespace LoginAPI.Services;

/// <summary>
/// Interface for device management operations.
/// Handles device creation, listing, revocation, and labeling.
/// </summary>
public interface IDeviceService
{
    /// <summary>
    /// Creates a new device or updates an existing one for a user.
    /// Matches devices by user ID and user agent, or creates new if no match.
    /// </summary>
    Task<AuthDevice> CreateOrUpdateDeviceAsync(
        Guid userId,
        string? deviceLabel,
        string? userAgent,
        string? ipAddress,
        bool isPersistent);

    /// <summary>
    /// Gets all devices for a user (excluding revoked devices).
    /// </summary>
    Task<List<DeviceInfo>> GetUserDevicesAsync(Guid userId, Guid? currentDeviceId);

    /// <summary>
    /// Revokes a specific device (marks as revoked and invalidates tokens).
    /// </summary>
    Task<bool> RevokeDeviceAsync(Guid deviceId, Guid userId);

    /// <summary>
    /// Revokes all devices for a user (sign out of all devices).
    /// </summary>
    Task RevokeAllDevicesAsync(Guid userId);
}

