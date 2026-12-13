using Crypto.Server.Models;

namespace Crypto.Server.Data;

public class UserRepository
{
    private readonly Database _database;

    public UserRepository(Database database)
    {
        _database = database;
    }

    public bool TryCreate(string login, byte[] passwordHash, byte[] salt, int iterations)
    {
        using var connection = _database.OpenConnection();

        using var command = connection.CreateCommand();

        command.CommandText = """
        INSERT INTO Users (Login, PasswordHash, Salt, Iterations)
        VALUES ($login, $hash, $salt, $iterations)
        ON CONFLICT(Login) DO NOTHING;
        """;

        command.Parameters.AddWithValue("$login", login);
        command.Parameters.AddWithValue("$hash", passwordHash);
        command.Parameters.AddWithValue("$salt", salt);
        command.Parameters.AddWithValue("$iterations", iterations);

        return command.ExecuteNonQuery() == 1;
    }

    public User? FindByLogin(string login)
    {
        using var connection = _database.OpenConnection();

        using var command = connection.CreateCommand();

        command.CommandText = """
        SELECT Id, Login, PasswordHash, Salt, Iterations
        FROM Users
        WHERE Login = $login;
        """;

        command.Parameters.AddWithValue("$login", login);

        using var reader = command.ExecuteReader();

        if (!reader.Read())
            return null;

        return new User
        {
            Id = reader.GetInt64(0),
            Login = reader.GetString(1),
            PasswordHash = (byte[])reader["PasswordHash"],
            Salt = (byte[])reader["Salt"],
            Iterations = reader.GetInt32(4)
        };
    }
}