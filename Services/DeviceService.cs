using LoginAPI.Data;
using LoginAPI.Models;
using LoginAPI.Models.DTOs;
using Microsoft.EntityFrameworkCore;

namespace LoginAPI.Services;

/// <summary>
/// Service for managing user devices and persistent sessions.
/// Tracks trusted devices, handles device labeling, and manages device revocation.
/// </summary>
public class DeviceService : IDeviceService
{
    private readonly AuthDbContext _context;
    private readonly IRefreshTokenService _refreshTokenService;
    private readonly ILogger<DeviceService> _logger;
    private readonly IConfiguration _configuration;

    public DeviceService(
        AuthDbContext context,
        IRefreshTokenService refreshTokenService,
        ILogger<DeviceService> logger,
        IConfiguration configuration)
    {
        _context = context;
        _refreshTokenService = refreshTokenService;
        _logger = logger;
        _configuration = configuration;
    }

    /// <summary>
    /// Creates a new device record or updates an existing one.
    /// Attempts to match by user ID and user agent to avoid creating duplicate devices.
    /// For persistent sessions, sets trusted_until_utc to 30 days in the future.
    /// </summary>
    public async Task<AuthDevice> CreateOrUpdateDeviceAsync(
        Guid userId,
        string? deviceLabel,
        string? userAgent,
        string? ipAddress,
        bool isPersistent)
    {
        // Try to find existing device for this user and user agent (non-revoked)
        var existingDevice = await _context.AuthDevices
            .Where(d => d.UserId == userId && 
                       d.UserAgent == userAgent && 
                       !d.IsRevoked)
            .FirstOrDefaultAsync();

        if (existingDevice != null)
        {
            // Update existing device
            existingDevice.IpLast = ipAddress;
            existingDevice.LastUsedUtc = DateTime.UtcNow;

            // Update device label if provided
            if (!string.IsNullOrEmpty(deviceLabel))
            {
                existingDevice.DeviceLabel = deviceLabel;
            }

            // Update trusted until date for persistent sessions
            if (isPersistent)
            {
                var expirationDays = int.Parse(_configuration["JwtSettings:RefreshTokenExpirationDays"] ?? "30");
                existingDevice.TrustedUntilUtc = DateTime.UtcNow.AddDays(expirationDays);
            }
            else
            {
                // Non-persistent - don't set trusted until (expires when browser closes)
                existingDevice.TrustedUntilUtc = null;
            }

            await _context.SaveChangesAsync();
            return existingDevice;
        }

        // Create new device
        var device = new AuthDevice
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            DeviceLabel = deviceLabel,
            UserAgent = userAgent,
            IpFirst = ipAddress,
            IpLast = ipAddress,
            CreatedUtc = DateTime.UtcNow,
            LastUsedUtc = DateTime.UtcNow,
            IsRevoked = false
        };

        // Set trusted until date for persistent sessions
        if (isPersistent)
        {
            var expirationDays = int.Parse(_configuration["JwtSettings:RefreshTokenExpirationDays"] ?? "30");
            device.TrustedUntilUtc = DateTime.UtcNow.AddDays(expirationDays);
        }
        // else: TrustedUntilUtc remains null for non-persistent sessions

        _context.AuthDevices.Add(device);
        await _context.SaveChangesAsync();

        _logger.LogInformation("New device created for user {UserId}: {DeviceLabel}", userId, deviceLabel);

        return device;
    }

    /// <summary>
    /// Gets all active (non-revoked) devices for a user.
    /// Includes metadata like labels, IP addresses, and last used timestamps.
    /// </summary>
    public async Task<List<DeviceInfo>> GetUserDevicesAsync(Guid userId, Guid? currentDeviceId)
    {
        var devices = await _context.AuthDevices
            .Where(d => d.UserId == userId && !d.IsRevoked)
            .OrderByDescending(d => d.LastUsedUtc ?? d.CreatedUtc)
            .ToListAsync();

        return devices.Select(d => new DeviceInfo
        {
            Id = d.Id,
            DeviceLabel = d.DeviceLabel,
            UserAgent = d.UserAgent,
            IpFirst = d.IpFirst,
            IpLast = d.IpLast,
            TrustedUntilUtc = d.TrustedUntilUtc,
            CreatedUtc = d.CreatedUtc,
            LastUsedUtc = d.LastUsedUtc,
            IsCurrentDevice = d.Id == currentDeviceId
        }).ToList();
    }

    /// <summary>
    /// Revokes a specific device.
    /// Verifies the device belongs to the user before revoking.
    /// Also revokes all refresh tokens associated with the device.
    /// </summary>
    public async Task<bool> RevokeDeviceAsync(Guid deviceId, Guid userId)
    {
        var device = await _context.AuthDevices
            .FirstOrDefaultAsync(d => d.Id == deviceId && d.UserId == userId);

        if (device == null)
        {
            return false; // Device not found or doesn't belong to user
        }

        // Revoke device
        device.IsRevoked = true;
        
        // Revoke all tokens for this device
        await _refreshTokenService.RevokeDeviceTokensAsync(deviceId);

        await _context.SaveChangesAsync();

        _logger.LogInformation("Device {DeviceId} revoked by user {UserId}", deviceId, userId);

        return true;
    }

    /// <summary>
    /// Revokes all devices for a user (sign out of all devices).
    /// Also revokes all refresh tokens.
    /// </summary>
    public async Task RevokeAllDevicesAsync(Guid userId)
    {
        // Mark all devices as revoked
        var devices = await _context.AuthDevices
            .Where(d => d.UserId == userId && !d.IsRevoked)
            .ToListAsync();

        foreach (var device in devices)
        {
            device.IsRevoked = true;
        }

        // Revoke all tokens for this user
        await _refreshTokenService.RevokeUserTokensAsync(userId);

        await _context.SaveChangesAsync();

        _logger.LogInformation("All devices revoked for user {UserId}", userId);
    }
}

