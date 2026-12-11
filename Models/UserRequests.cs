using System.ComponentModel.DataAnnotations;

namespace BasicUseApi.Models;

public sealed record RegisterRequest(
    [property: Required, EmailAddress, StringLength(254)] string Email,
    [property: Required, StringLength(128, MinimumLength = 12)] string Password,
    [property: Required, StringLength(80, MinimumLength = 1), RegularExpression(@".*\S.*")] string DisplayName);

public sealed record LoginRequest(
    [property: Required, EmailAddress, StringLength(254)] string Email,
    [property: Required, StringLength(128, MinimumLength = 12)] string Password);

public sealed record UpdateUserRequest(
    [property: Required, EmailAddress, StringLength(254)] string Email,
    [property: Required, StringLength(80, MinimumLength = 1), RegularExpression(@".*\S.*")] string DisplayName);

public sealed record UserProfile(Guid Id, string Email, string DisplayName, DateTimeOffset CreatedAtUtc);

public sealed record AuthResponse(UserProfile User, string AccessToken, DateTimeOffset ExpiresAtUtc);
