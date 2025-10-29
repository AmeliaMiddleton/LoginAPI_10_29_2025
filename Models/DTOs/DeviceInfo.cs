namespace LoginAPI.Models.DTOs;

/// <summary>
/// Information about a user's trusted device.
/// Returned by the /api/auth/devices endpoint.
/// </summary>
public class DeviceInfo
{
    public Guid Id { get; set; }
    public string? DeviceLabel { get; set; }
    public string? UserAgent { get; set; }
    public string? IpFirst { get; set; }
    public string? IpLast { get; set; }
    public DateTime? TrustedUntilUtc { get; set; }
    public DateTime CreatedUtc { get; set; }
    public DateTime? LastUsedUtc { get; set; }
    public bool IsCurrentDevice { get; set; } // True if this is the device making the request
}

