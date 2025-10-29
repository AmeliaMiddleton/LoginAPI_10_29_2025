using System.Security.Claims;
using LoginAPI.Data;
using LoginAPI.Models;
using LoginAPI.Models.DTOs;
using Microsoft.EntityFrameworkCore;

namespace LoginAPI.Services;

/// <summary>
/// Service for user authentication operations: signup, login, and user management.
/// Handles password verification, account lockout, and session initialization.
/// </summary>
public class AuthService : IAuthService
{
    private readonly AuthDbContext _context;
    private readonly IPasswordService _passwordService;
    private readonly IJwtService _jwtService;
    private readonly IRefreshTokenService _refreshTokenService;
    private readonly IDeviceService _deviceService;
    private readonly ILogger<AuthService> _logger;
    private readonly IConfiguration _configuration;

    // Account lockout configuration
    private const int MaxFailedAttempts = 5;
    private const int LockoutDurationMinutes = 10;

    public AuthService(
        AuthDbContext context,
        IPasswordService passwordService,
        IJwtService jwtService,
        IRefreshTokenService refreshTokenService,
        IDeviceService deviceService,
        ILogger<AuthService> logger,
        IConfiguration configuration)
    {
        _context = context;
        _passwordService = passwordService;
        _jwtService = jwtService;
        _refreshTokenService = refreshTokenService;
        _deviceService = deviceService;
        _logger = logger;
        _configuration = configuration;
    }

    /// <summary>
    /// Registers a new user account.
    /// Validates that email is unique and hashes password before storing.
    /// </summary>
    public async Task<User> SignupAsync(SignupRequest request)
    {
        // Check if email already exists
        if (await _context.Users.AnyAsync(u => u.Email == request.Email))
        {
            throw new InvalidOperationException("Email already registered");
        }

        // Validate password length (should be validated in DTO, but double-check here)
        if (request.Password.Length < 14)
        {
            throw new ArgumentException("Password must be at least 14 characters long");
        }

        // Hash password before storing (never store plain text)
        var passwordHash = _passwordService.HashPassword(request.Password);

        // Create new user
        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = request.Email.ToLowerInvariant(), // Normalize email to lowercase
            PasswordHash = passwordHash,
            DisplayName = request.DisplayName,
            CreatedUtc = DateTime.UtcNow,
            IsActive = true,
            FailedLoginAttempts = 0
        };

        // Save to database
        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        _logger.LogInformation("New user registered: {Email}", user.Email);

        return user;
    }

    /// <summary>
    /// Authenticates a user and creates a session.
    /// Implements account lockout after 5 failed attempts (10-minute lockout).
    /// Creates device record and refresh token if "Remember Me" is checked.
    /// </summary>
    public async Task<AuthResponse?> LoginAsync(LoginRequest request, string? ipAddress, string? userAgent)
    {
        // Normalize email to lowercase for lookup
        var email = request.Email.ToLowerInvariant();

        // Find user by email
        var user = await _context.Users.FirstOrDefaultAsync(u => u.Email == email);

        // Check account lockout (even if user doesn't exist, to prevent user enumeration)
        var isLockedOut = user != null && 
                         user.LockedUntilUtc.HasValue && 
                         user.LockedUntilUtc > DateTime.UtcNow;

        if (isLockedOut)
        {
            _logger.LogWarning("Login attempt for locked account: {Email}", email);
            throw new UnauthorizedAccessException("Account is locked due to too many failed login attempts. Please try again later.");
        }

        // Verify password if user exists
        bool isPasswordValid = false;
        if (user != null)
        {
            isPasswordValid = _passwordService.VerifyPassword(request.Password, user.PasswordHash);
        }

        // If password is invalid (or user doesn't exist), increment failed attempts
        if (user != null && !isPasswordValid)
        {
            user.FailedLoginAttempts++;

            // Lock account after max failed attempts
            if (user.FailedLoginAttempts >= MaxFailedAttempts)
            {
                user.LockedUntilUtc = DateTime.UtcNow.AddMinutes(LockoutDurationMinutes);
                _logger.LogWarning("Account locked after {Attempts} failed attempts: {Email}", 
                    user.FailedLoginAttempts, email);
            }

            await _context.SaveChangesAsync();

            // Log failed attempt for audit
            _logger.LogWarning("Failed login attempt for {Email} from {IpAddress}", email, ipAddress);

            // Return null to indicate login failed (don't reveal if email exists)
            return null;
        }

        // If user doesn't exist, return null (prevent user enumeration)
        if (user == null)
        {
            _logger.LogWarning("Login attempt with non-existent email: {Email}", email);
            return null;
        }

        // Check if account is active
        if (!user.IsActive)
        {
            _logger.LogWarning("Login attempt for inactive account: {Email}", email);
            throw new UnauthorizedAccessException("Account is inactive");
        }

        // Login successful - reset failed attempts and update last login
        user.FailedLoginAttempts = 0;
        user.LockedUntilUtc = null;
        user.LastLoginUtc = DateTime.UtcNow;
        await _context.SaveChangesAsync();

        // Create or get device for this session
        AuthDevice device;
        if (request.RememberMe)
        {
            // Create persistent device (trusted for 30 days)
            device = await _deviceService.CreateOrUpdateDeviceAsync(
                user.Id,
                request.DeviceLabel,
                userAgent,
                ipAddress,
                isPersistent: true
            );
        }
        else
        {
            // Create non-persistent device (session only)
            device = await _deviceService.CreateOrUpdateDeviceAsync(
                user.Id,
                request.DeviceLabel,
                userAgent,
                ipAddress,
                isPersistent: false
            );
        }

        // Generate refresh token (will be sent as cookie)
        var refreshToken = await _refreshTokenService.GenerateRefreshTokenAsync(
            user.Id,
            device.Id,
            request.RememberMe
        );

        // Generate JWT access token
        var accessToken = _jwtService.GenerateAccessToken(user, device.Id);

        // Calculate expiration time in seconds
        var expiresIn = int.Parse(_configuration["JwtSettings:AccessTokenExpirationMinutes"] ?? "15") * 60;

        // Return authentication response
        // Note: Refresh token is handled separately as a cookie in the controller
        return new AuthResponse
        {
            AccessToken = accessToken,
            TokenType = "Bearer",
            ExpiresIn = expiresIn,
            User = new UserInfo
            {
                Id = user.Id,
                Email = user.Email,
                DisplayName = user.DisplayName
            }
        };
    }

    /// <summary>
    /// Gets user information by ID.
    /// </summary>
    public async Task<User?> GetUserByIdAsync(Guid userId)
    {
        return await _context.Users.FindAsync(userId);
    }
}

