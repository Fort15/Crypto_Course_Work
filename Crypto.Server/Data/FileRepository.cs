using Crypto.Server.Models;

namespace Crypto.Server.Data;

public class FileRepository
{
    private readonly Database _database;

    public FileRepository(Database database)
    {
        _database = database;
    }

    public void Add(StoredFile file)
    {
        using var connection = _database.OpenConnection();
        using var command = connection.CreateCommand();

        command.CommandText = """
            INSERT INTO Files (Id, UserId, Name, Size)
            VALUES ($id, $userId, $name, $size);
            """;

        command.Parameters.AddWithValue("$id", file.Id);
        command.Parameters.AddWithValue("$userId", file.UserId);
        command.Parameters.AddWithValue("$name", file.Name);
        command.Parameters.AddWithValue("$size", file.Size);

        command.ExecuteNonQuery();
    }

    public List<StoredFile> ListByUser(long userId, int limit, long offset)
    {
        using var connection = _database.OpenConnection();
        using var command = connection.CreateCommand();

        command.CommandText = """
        SELECT Id, UserId, Name, Size
        FROM Files
        WHERE UserId = $userId
        ORDER BY Name, Id
        LIMIT $limit OFFSET $offset;
        """;

        command.Parameters.AddWithValue("$userId", userId);
        command.Parameters.AddWithValue("$limit", limit);
        command.Parameters.AddWithValue("$offset", offset);

        using var reader = command.ExecuteReader();

        var files = new List<StoredFile>();

        while (reader.Read())
        {
            files.Add(new StoredFile
            {
                Id = reader.GetString(0),
                UserId = reader.GetInt64(1),
                Name = reader.GetString(2),
                Size = reader.GetInt64(3)
            });
        }

        return files;
    }

    public StoredFile? Find(long userId, string id)
    {
        using var connection = _database.OpenConnection();
        using var command = connection.CreateCommand();

        command.CommandText = """
        SELECT Id, UserId, Name, Size
        FROM Files
        WHERE Id = $id AND UserId = $userId;
        """;

        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$userId", userId);

        using var reader = command.ExecuteReader();

        if (!reader.Read())
            return null;

        return new StoredFile
        {
            Id = reader.GetString(0),
            UserId = reader.GetInt64(1),
            Name = reader.GetString(2),
            Size = reader.GetInt64(3)
        };
    }

    public bool Delete(long userId, string id)
    {
        using var connection = _database.OpenConnection();
        using var command = connection.CreateCommand();

        command.CommandText = """
        DELETE FROM Files
        WHERE Id = $id AND UserId = $userId;
        """;

        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$userId", userId);

        return command.ExecuteNonQuery() == 1;
    }

    public List<StoredFile> GetBatch(string afterId, int limit)
    {
        using var connection = _database.OpenConnection();

        using var command = connection.CreateCommand();

        command.CommandText = """
        SELECT Id, UserId, Name, Size
        FROM Files
        WHERE Id > $afterId
        ORDER BY Id
        LIMIT $limit;
        """;

        command.Parameters.AddWithValue("$afterId", afterId);
        command.Parameters.AddWithValue("$limit", limit);

        using var reader = command.ExecuteReader();

        var files = new List<StoredFile>();

        while (reader.Read())
        {
            files.Add(new StoredFile
            {
                Id = reader.GetString(0),
                UserId = reader.GetInt64(1),
                Name = reader.GetString(2),
                Size = reader.GetInt64(3)
            });
        }

        return files;
    }
}