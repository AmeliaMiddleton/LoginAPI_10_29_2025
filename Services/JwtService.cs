using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using LoginAPI.Models;

namespace LoginAPI.Services;

/// <summary>
/// Service for generating and validating JWT access tokens.
/// Uses RS256 (RSA) signing for enhanced security over HS256.
/// Tokens have a 15-minute expiration and include user claims.
/// </summary>
public class JwtService : IJwtService
{
    private readonly RSA _rsaPrivateKey;
    private readonly RSA _rsaPublicKey;
    private readonly string _issuer;
    private readonly string _audience;
    private readonly int _expirationMinutes;

    /// <summary>
    /// Initializes the JWT service with RSA keys and configuration.
    /// </summary>
    /// <param name="configuration">IConfiguration to read JWT settings</param>
    public JwtService(IConfiguration configuration)
    {
        // Load JWT configuration from appsettings.json
        var jwtSettings = configuration.GetSection("JwtSettings");
        _issuer = jwtSettings["Issuer"] ?? "GeekAmuAuth";
        _audience = jwtSettings["Audience"] ?? "GeekAmuApps";
        _expirationMinutes = int.Parse(jwtSettings["AccessTokenExpirationMinutes"] ?? "15");

        // Load RSA keys from files (or generate if not exists - for development)
        // In production, keys should be stored in Azure Key Vault or AWS Secrets Manager
        var privateKeyPath = jwtSettings["RsaPrivateKeyPath"] ?? "keys/private_key.pem";
        var publicKeyPath = jwtSettings["RsaPublicKeyPath"] ?? "keys/public_key.pem";

        _rsaPrivateKey = LoadOrGenerateRsaKey(privateKeyPath, isPrivate: true);
        _rsaPublicKey = LoadOrGenerateRsaKey(publicKeyPath, isPrivate: false);
    }

    /// <summary>
    /// Generates a JWT access token signed with RS256.
    /// Includes standard claims: sub (user ID), email, jti (token ID), exp, iat, nbf
    /// </summary>
    public string GenerateAccessToken(User user, Guid? deviceId = null)
    {
        // Create claims for the token
        var claims = new List<Claim>
        {
            // Subject claim - user's unique identifier
            new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            
            // Email claim
            new Claim(JwtRegisteredClaimNames.Email, user.Email),
            
            // JWT ID claim - unique token identifier for replay prevention
            new Claim(JwtRegisteredClaimNames.Jti, GenerateJti()),
            
            // Issued at time
            new Claim(JwtRegisteredClaimNames.Iat, 
                DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(), 
                ClaimValueTypes.Integer64),
        };

        // Add display name if available
        if (!string.IsNullOrEmpty(user.DisplayName))
        {
            claims.Add(new Claim(ClaimTypes.Name, user.DisplayName));
        }

        // Add device ID if provided (for device-specific tokens)
        if (deviceId.HasValue)
        {
            claims.Add(new Claim("device_id", deviceId.Value.ToString()));
        }

        // Create signing credentials with RSA private key
        var signingCredentials = new SigningCredentials(
            new RsaSecurityKey(_rsaPrivateKey),
            SecurityAlgorithms.RsaSha256 // RS256 algorithm
        );

        // Configure token descriptor
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(claims),
            Expires = DateTime.UtcNow.AddMinutes(_expirationMinutes), // 15-minute expiration
            Issuer = _issuer,
            Audience = _audience,
            SigningCredentials = signingCredentials,
            NotBefore = DateTime.UtcNow // Token valid from now
        };

        // Create and sign the token
        var tokenHandler = new JwtSecurityTokenHandler();
        var token = tokenHandler.CreateToken(tokenDescriptor);

        // Serialize token to string
        return tokenHandler.WriteToken(token);
    }

    /// <summary>
    /// Validates a JWT token and extracts claims.
    /// Verifies signature using public RSA key and checks expiration/issuer/audience.
    /// </summary>
    public ClaimsPrincipal? ValidateToken(string token)
    {
        try
        {
            var tokenHandler = new JwtSecurityTokenHandler();
            
            // Configure token validation parameters
            var validationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new RsaSecurityKey(_rsaPublicKey), // Use public key to verify signature
                ValidateIssuer = true,
                ValidIssuer = _issuer,
                ValidateAudience = true,
                ValidAudience = _audience,
                ValidateLifetime = true, // Check expiration
                ClockSkew = TimeSpan.Zero // No clock skew tolerance for strict validation
            };

            // Validate and parse the token
            var principal = tokenHandler.ValidateToken(token, validationParameters, out SecurityToken validatedToken);

            return principal;
        }
        catch
        {
            // Token is invalid (expired, wrong signature, malformed, etc.)
            return null;
        }
    }

    /// <summary>
    /// Generates a unique JWT ID (jti) for each token.
    /// Used for replay prevention - each token has a unique identifier.
    /// </summary>
    public string GenerateJti()
    {
        return Guid.NewGuid().ToString();
    }

    /// <summary>
    /// Loads RSA key from file, or generates a new one if file doesn't exist (dev only).
    /// In production, keys should be loaded from secure storage.
    /// </summary>
    private RSA LoadOrGenerateRsaKey(string keyPath, bool isPrivate)
    {
        var rsa = RSA.Create();

        // Create directory if it doesn't exist
        var directory = Path.GetDirectoryName(keyPath);
        if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
        {
            Directory.CreateDirectory(directory);
        }

        // Try to load existing key
        if (File.Exists(keyPath))
        {
            var keyData = File.ReadAllText(keyPath);
            
            if (isPrivate)
            {
                // Import private key (PEM format)
                rsa.ImportFromPem(keyData);
            }
            else
            {
                // Import public key (PEM format)
                rsa.ImportFromPem(keyData);
            }
        }
        else
        {
            // Generate new key pair (development only - for production, use proper key management)
            // Note: This should only happen in development. Production keys should be securely generated.
            rsa = RSA.Create(2048); // 2048-bit key for security

            if (isPrivate)
            {
                // Export private key to PEM format
                var privateKeyPem = rsa.ExportRSAPrivateKeyPem();
                File.WriteAllText(keyPath, privateKeyPem);
                
                // Also generate public key if generating private key
                var publicKeyPath = keyPath.Replace("private_key.pem", "public_key.pem");
                var publicKeyPem = rsa.ExportRSAPublicKeyPem();
                File.WriteAllText(publicKeyPath, publicKeyPem);
            }
        }

        return rsa;
    }
}

