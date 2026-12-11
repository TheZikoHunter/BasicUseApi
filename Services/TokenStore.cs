using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace BasicUseApi.Services;

public sealed class TokenStore
{
    private static readonly TimeSpan TokenLifetime = TimeSpan.FromHours(8);
    private readonly ConcurrentDictionary<string, TokenEntry> _tokens = new(StringComparer.Ordinal);

    public IssuedToken Issue(Guid userId)
    {
        var value = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
        var expiresAtUtc = DateTimeOffset.UtcNow.Add(TokenLifetime);
        _tokens[value] = new TokenEntry(userId, expiresAtUtc);
        return new IssuedToken(value, expiresAtUtc);
    }

    public Guid? GetUserId(string token)
    {
        if (!_tokens.TryGetValue(token, out var entry))
        {
            return null;
        }

        if (entry.ExpiresAtUtc <= DateTimeOffset.UtcNow)
        {
            _tokens.TryRemove(token, out _);
            return null;
        }

        return entry.UserId;
    }

    public void RevokeUserTokens(Guid userId)
    {
        foreach (var token in _tokens)
        {
            if (token.Value.UserId == userId)
            {
                _tokens.TryRemove(token.Key, out _);
            }
        }
    }

    private sealed record TokenEntry(Guid UserId, DateTimeOffset ExpiresAtUtc);
}

public sealed record IssuedToken(string Value, DateTimeOffset ExpiresAtUtc);
