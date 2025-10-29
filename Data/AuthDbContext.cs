using Microsoft.EntityFrameworkCore;
using LoginAPI.Models;

namespace LoginAPI.Data;

/// <summary>
/// Entity Framework DbContext for the authentication database.
/// Manages database connections and entity configurations.
/// </summary>
public class AuthDbContext : DbContext
{
    public AuthDbContext(DbContextOptions<AuthDbContext> options) : base(options)
    {
    }

    /// <summary>
    /// Users table - stores user accounts and credentials
    /// </summary>
    public DbSet<User> Users { get; set; }

    /// <summary>
    /// AuthDevices table - stores trusted devices for persistent sessions
    /// </summary>
    public DbSet<AuthDevice> AuthDevices { get; set; }

    /// <summary>
    /// AuthRefreshTokens table - stores hashed refresh tokens
    /// </summary>
    public DbSet<AuthRefreshToken> AuthRefreshTokens { get; set; }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // User entity configuration
        modelBuilder.Entity<User>(entity =>
        {
            // Primary key
            entity.HasKey(e => e.Id);

            // Email must be unique (used as username)
            entity.HasIndex(e => e.Email).IsUnique();

            // Configure relationships
            entity.HasMany(e => e.Devices)
                  .WithOne(d => d.User)
                  .HasForeignKey(d => d.UserId)
                  .OnDelete(DeleteBehavior.Cascade); // Delete devices when user is deleted

            entity.HasMany(e => e.RefreshTokens)
                  .WithOne(t => t.User)
                  .HasForeignKey(t => t.UserId)
                  .OnDelete(DeleteBehavior.Cascade); // Delete tokens when user is deleted
        });

        // AuthDevice entity configuration
        modelBuilder.Entity<AuthDevice>(entity =>
        {
            entity.HasKey(e => e.Id);

            // Foreign key relationship to User
            entity.HasOne(e => e.User)
                  .WithMany(u => u.Devices)
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);

            // Relationship to refresh tokens
            entity.HasMany(e => e.RefreshTokens)
                  .WithOne(t => t.Device)
                  .HasForeignKey(t => t.DeviceId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        // AuthRefreshToken entity configuration
        modelBuilder.Entity<AuthRefreshToken>(entity =>
        {
            entity.HasKey(e => e.Id);

            // Foreign key relationships
            entity.HasOne(e => e.User)
                  .WithMany(u => u.RefreshTokens)
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);

            entity.HasOne(e => e.Device)
                  .WithMany(d => d.RefreshTokens)
                  .HasForeignKey(e => e.DeviceId)
                  .OnDelete(DeleteBehavior.Cascade);

            // Index on token hash for fast lookups during validation
            entity.HasIndex(e => e.TokenHash);
            
            // Index on expiry for cleanup queries
            entity.HasIndex(e => e.ExpiresUtc);
        });
    }
}

