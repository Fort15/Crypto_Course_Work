using System.Security.Cryptography;
using System.Text;
using Crypto.Server.Data;
using System.Net.Http.Headers;

namespace Crypto.Server.Services;

public class SessionService
{
    private readonly Database _database;

    private const int TokenSize = 32;
    private const int LifetimeHours = 24;

    public SessionService(Database database)
    {
        _database = database;
    }
    private static string HashToken(string token)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(token);

        byte[] hash = SHA256.HashData(bytes);

        return Convert.ToHexString(hash);
    }

    public (string Token, long ExpiresAt) Create(long userId)
    {
        byte[] randomBytes = RandomNumberGenerator.GetBytes(TokenSize);

        string token = Convert.ToHexString(randomBytes);

        string tokenHash = HashToken(token);

        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        long expiresAt = now + LifetimeHours * 3600;

        using var connection = _database.OpenConnection();

        using var command = connection.CreateCommand();

        command.CommandText = """
        DELETE FROM Sessions
        WHERE ExpiresAt <= $now;

        INSERT INTO Sessions (TokenHash, UserId, ExpiresAt)
        VALUES ($hash, $userId, $expiresAt);
        """;

        command.Parameters.AddWithValue("$now", now);
        command.Parameters.AddWithValue("$hash", tokenHash);
        command.Parameters.AddWithValue("$userId", userId);
        command.Parameters.AddWithValue("$expiresAt", expiresAt);

        command.ExecuteNonQuery();

        return (token, expiresAt);
    }

    public long? GetUserId(string authorization)
    {
        if (!AuthenticationHeaderValue.TryParse(authorization, out var header)) return null;

        if (!string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase)) return null;

        string? token = header.Parameter;

        if (token == null || token.Length != TokenSize * 2)
            return null;

        string tokenHash = HashToken(token);

        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        using var connection = _database.OpenConnection();

        using var command = connection.CreateCommand();

        command.CommandText = """
        SELECT UserId
        FROM Sessions
        WHERE TokenHash = $hash
          AND ExpiresAt > $now;
        """;

        command.Parameters.AddWithValue("$hash", tokenHash);
        command.Parameters.AddWithValue("$now", now);

        object? result = command.ExecuteScalar();

        if (result is long)
        {
            long userId = (long)result;
            return userId;
        }

        return null;
    }
}