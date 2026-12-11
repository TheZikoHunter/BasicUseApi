using System.Security.Cryptography;
using BasicUseApi.Models;

namespace BasicUseApi.Services;

public sealed class UserStore
{
    private const int PasswordIterations = 600_000;
    private const int SaltSize = 16;
    private const int HashSize = 32;
    private readonly object _lock = new();
    private readonly Dictionary<Guid, UserAccount> _users = [];
    private readonly Dictionary<string, Guid> _userIdsByEmail = new(StringComparer.OrdinalIgnoreCase);

    public UserAccount? Create(string email, string displayName, string password)
    {
        var normalizedEmail = NormalizeEmail(email);
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var passwordHash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            PasswordIterations,
            HashAlgorithmName.SHA256,
            HashSize);
        var account = new UserAccount(
            Guid.NewGuid(),
            normalizedEmail,
            displayName.Trim(),
            DateTimeOffset.UtcNow,
            salt,
            passwordHash);

        lock (_lock)
        {
            if (_userIdsByEmail.ContainsKey(normalizedEmail))
            {
                return null;
            }

            _users.Add(account.Id, account);
            _userIdsByEmail.Add(normalizedEmail, account.Id);
            return account;
        }
    }

    public UserAccount? Authenticate(string email, string password)
    {
        UserAccount? account;
        lock (_lock)
        {
            account = _userIdsByEmail.TryGetValue(NormalizeEmail(email), out var userId)
                ? _users.GetValueOrDefault(userId)
                : null;
        }

        if (account is null)
        {
            return null;
        }

        var passwordHash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            account.PasswordSalt,
            PasswordIterations,
            HashAlgorithmName.SHA256,
            HashSize);
        return CryptographicOperations.FixedTimeEquals(passwordHash, account.PasswordHash)
            ? account
            : null;
    }

    public UserAccount? Get(Guid id)
    {
        lock (_lock)
        {
            return _users.GetValueOrDefault(id);
        }
    }

    public (UserUpdateResult Result, UserAccount? Account) Update(Guid id, string email, string displayName)
    {
        var normalizedEmail = NormalizeEmail(email);
        lock (_lock)
        {
            if (!_users.TryGetValue(id, out var existing))
            {
                return (UserUpdateResult.NotFound, null);
            }

            if (_userIdsByEmail.TryGetValue(normalizedEmail, out var otherUserId) && otherUserId != id)
            {
                return (UserUpdateResult.EmailAlreadyExists, null);
            }

            _userIdsByEmail.Remove(existing.Email);
            var updated = existing with { Email = normalizedEmail, DisplayName = displayName.Trim() };
            _users[id] = updated;
            _userIdsByEmail.Add(normalizedEmail, id);
            return (UserUpdateResult.Updated, updated);
        }
    }

    public bool Delete(Guid id)
    {
        lock (_lock)
        {
            if (!_users.Remove(id, out var account))
            {
                return false;
            }

            _userIdsByEmail.Remove(account.Email);
            return true;
        }
    }

    public static UserProfile ToProfile(UserAccount account) =>
        new(account.Id, account.Email, account.DisplayName, account.CreatedAtUtc);

    private static string NormalizeEmail(string email) => email.Trim().ToLowerInvariant();
}

public sealed record UserAccount(
    Guid Id,
    string Email,
    string DisplayName,
    DateTimeOffset CreatedAtUtc,
    byte[] PasswordSalt,
    byte[] PasswordHash);

public enum UserUpdateResult
{
    Updated,
    EmailAlreadyExists,
    NotFound
}
