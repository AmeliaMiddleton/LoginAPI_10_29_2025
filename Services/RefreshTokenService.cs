using System.Security.Cryptography;
using System.Text;
using BCrypt.Net;
using LoginAPI.Data;
using LoginAPI.Models;
using Microsoft.EntityFrameworkCore;

namespace LoginAPI.Services;

/// <summary>
/// Service for managing refresh tokens with rotation and revocation.
/// Refresh tokens are opaque (random strings) and stored as BCrypt hashes in the database.
/// Implements token rotation: each token can only be used once, old tokens are invalidated.
/// </summary>
public class RefreshTokenService : IRefreshTokenService
{
    private readonly AuthDbContext _context;
    private readonly IConfiguration _configuration;
    private readonly ILogger<RefreshTokenService> _logger;

    public RefreshTokenService(
        AuthDbContext context, 
        IConfiguration configuration,
        ILogger<RefreshTokenService> logger)
    {
        _context = context;
        _configuration = configuration;
        _logger = logger;
    }

    /// <summary>
    /// Generates a new opaque refresh token (256 random bits = 32 bytes = 64 hex characters).
    /// Stores the token as a BCrypt hash in the database for security.
    /// </summary>
    public async Task<string> GenerateRefreshTokenAsync(Guid userId, Guid deviceId, bool isPersistent)
    {
        // Generate a cryptographically secure random token (256 bits = 32 bytes)
        var tokenBytes = new byte[32];
        using (var rng = RandomNumberGenerator.Create())
        {
            rng.GetBytes(tokenBytes);
        }

        // Convert to hexadecimal string (64 characters)
        var plainToken = Convert.ToHexString(tokenBytes);

        // Hash the token with BCrypt before storing (never store plain tokens)
        var tokenHash = BCrypt.Net.BCrypt.HashPassword(plainToken, workFactor: 12);

        // Calculate expiration (30 days for persistent, shorter for session)
        var expirationDays = isPersistent 
            ? int.Parse(_configuration["JwtSettings:RefreshTokenExpirationDays"] ?? "30")
            : 1; // Non-persistent tokens expire in 1 day (browser session)

        // Create refresh token entity
        var refreshToken = new AuthRefreshToken
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            DeviceId = deviceId,
            TokenHash = tokenHash,
            ExpiresUtc = DateTime.UtcNow.AddDays(expirationDays),
            CreatedUtc = DateTime.UtcNow
        };

        // Save to database
        _context.AuthRefreshTokens.Add(refreshToken);
        await _context.SaveChangesAsync();

        // Update device last used timestamp
        var device = await _context.AuthDevices.FindAsync(deviceId);
        if (device != null)
        {
            device.LastUsedUtc = DateTime.UtcNow;
            await _context.SaveChangesAsync();
        }

        // Return plain token (only time it's ever sent/visible)
        return plainToken;
    }

    /// <summary>
    /// Validates a refresh token by checking:
    /// 1. Token exists in database
    /// 2. Token hasn't expired
    /// 3. Token hasn't been revoked
    /// 4. Token hasn't been rotated (ReplacedBy is null)
    /// 5. Password verification matches (BCrypt compare)
    /// </summary>
    public async Task<(User user, AuthDevice device)?> ValidateRefreshTokenAsync(string token)
    {
        // Get all non-expired, non-revoked tokens (could be multiple, we'll verify each)
        var cutoffTime = DateTime.UtcNow;
        var candidates = await _context.AuthRefreshTokens
            .Include(t => t.User)
            .Include(t => t.Device)
            .Where(t => t.ExpiresUtc > cutoffTime && 
                       t.RevokedUtc == null && 
                       t.ReplacedBy == null)
            .ToListAsync();

        // Check each candidate token hash against the provided token
        // BCrypt comparison is needed because we hash tokens in the database
        foreach (var candidate in candidates)
        {
            try
            {
                // Verify the token against the stored hash
                if (BCrypt.Net.BCrypt.Verify(token, candidate.TokenHash))
                {
                    // Token is valid - update last used timestamp
                    candidate.LastUsedUtc = DateTime.UtcNow;
                    await _context.SaveChangesAsync();

                    // Return user and device
                    return (candidate.User, candidate.Device);
                }
            }
            catch
            {
                // Invalid hash format, continue to next candidate
                continue;
            }
        }

        // Token not found or invalid
        return null;
    }

    /// <summary>
    /// Rotates a refresh token - implements security best practice.
    /// When a refresh token is used, it's invalidated and a new one is created.
    /// This prevents token reuse attacks - if an old token is stolen and reused,
    /// we can detect it because the old token will already be marked as replaced.
    /// </summary>
    public async Task<string> RotateRefreshTokenAsync(string oldToken, Guid userId, Guid deviceId, bool isPersistent)
    {
        // First, find and validate the old token
        var oldTokenEntity = await _context.AuthRefreshTokens
            .Where(t => t.UserId == userId && 
                       t.DeviceId == deviceId &&
                       t.ExpiresUtc > DateTime.UtcNow &&
                       t.RevokedUtc == null &&
                       t.ReplacedBy == null)
            .ToListAsync();

        AuthRefreshToken? matchingOldToken = null;
        foreach (var candidate in oldTokenEntity)
        {
            try
            {
                if (BCrypt.Net.BCrypt.Verify(oldToken, candidate.TokenHash))
                {
                    matchingOldToken = candidate;
                    break;
                }
            }
            catch
            {
                continue;
            }
        }

        if (matchingOldToken == null)
        {
            // Token not found or invalid - potential security issue
            _logger.LogWarning("Attempt to rotate invalid refresh token for user {UserId}", userId);
            throw new UnauthorizedAccessException("Invalid refresh token");
        }

        // Check if token was already rotated (token reuse attack detection)
        if (matchingOldToken.ReplacedBy != null)
        {
            // Token reuse detected - this is a security incident!
            // Revoke all tokens for this device
            _logger.LogWarning("Token reuse detected for device {DeviceId} of user {UserId}. Revoking device.", 
                deviceId, userId);
            
            await RevokeDeviceTokensAsync(deviceId);
            
            // Mark device as revoked
            var device = await _context.AuthDevices.FindAsync(deviceId);
            if (device != null)
            {
                device.IsRevoked = true;
                await _context.SaveChangesAsync();
            }

            throw new UnauthorizedAccessException("Token already used. Device revoked for security.");
        }

        // Generate new token
        var newPlainToken = await GenerateRefreshTokenAsync(userId, deviceId, isPersistent);

        // Mark old token as replaced by new token
        var newTokenEntity = await _context.AuthRefreshTokens
            .Where(t => t.UserId == userId && t.DeviceId == deviceId)
            .OrderByDescending(t => t.CreatedUtc)
            .FirstAsync();

        matchingOldToken.ReplacedBy = newTokenEntity.Id;
        matchingOldToken.LastUsedUtc = DateTime.UtcNow;
        await _context.SaveChangesAsync();

        return newPlainToken;
    }

    /// <summary>
    /// Revokes a specific refresh token by marking it as revoked.
    /// </summary>
    public async Task RevokeTokenAsync(string token)
    {
        // Find the token (need to check all tokens and verify hash)
        var candidates = await _context.AuthRefreshTokens
            .Where(t => t.RevokedUtc == null)
            .ToListAsync();

        foreach (var candidate in candidates)
        {
            try
            {
                if (BCrypt.Net.BCrypt.Verify(token, candidate.TokenHash))
                {
                    candidate.RevokedUtc = DateTime.UtcNow;
                    await _context.SaveChangesAsync();
                    return;
                }
            }
            catch
            {
                continue;
            }
        }
    }

    /// <summary>
    /// Revokes all refresh tokens for a specific device.
    /// </summary>
    public async Task RevokeDeviceTokensAsync(Guid deviceId)
    {
        var tokens = await _context.AuthRefreshTokens
            .Where(t => t.DeviceId == deviceId && t.RevokedUtc == null)
            .ToListAsync();

        var now = DateTime.UtcNow;
        foreach (var token in tokens)
        {
            token.RevokedUtc = now;
        }

        await _context.SaveChangesAsync();
    }

    /// <summary>
    /// Revokes all refresh tokens for a user (sign out of all devices).
    /// </summary>
    public async Task RevokeUserTokensAsync(Guid userId)
    {
        var tokens = await _context.AuthRefreshTokens
            .Where(t => t.UserId == userId && t.RevokedUtc == null)
            .ToListAsync();

        var now = DateTime.UtcNow;
        foreach (var token in tokens)
        {
            token.RevokedUtc = now;
        }

        await _context.SaveChangesAsync();
    }
}

