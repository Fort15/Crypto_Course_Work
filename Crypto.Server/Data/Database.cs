using Microsoft.Data.Sqlite;

namespace Crypto.Server.Data;

public class Database
{
    private readonly string _connectionString;

    public Database(string contentRootPath)
    {
        string directory = Path.Combine(contentRootPath, "App_Data");

        Directory.CreateDirectory(directory);

        string databasePath = Path.Combine(directory, "crypto.db");

        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            ForeignKeys = true
        }.ToString();
    }

    public SqliteConnection OpenConnection()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();

        return connection;
    }

    public void Initialize()
    {
        using var connection = OpenConnection();

        using var command = connection.CreateCommand();

        command.CommandText = """
            CREATE TABLE IF NOT EXISTS Users
            (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                Login TEXT NOT NULL UNIQUE,
                PasswordHash BLOB NOT NULL,
                Salt BLOB NOT NULL,
                Iterations INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS Sessions
            (
                TokenHash TEXT PRIMARY KEY NOT NULL,
                UserId INTEGER NOT NULL,
                ExpiresAt INTEGER NOT NULL,

                FOREIGN KEY (UserId) REFERENCES Users(Id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS Files
            (
                Id TEXT PRIMARY KEY NOT NULL,
                UserId INTEGER NOT NULL,
                Name TEXT NOT NULL,
                Size INTEGER NOT NULL CHECK (Size >= 0),

                FOREIGN KEY (UserId) REFERENCES Users(Id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS IX_Files_UserId_Name_Id
                ON Files(UserId, Name, Id);

            CREATE INDEX IF NOT EXISTS IX_Sessions_ExpiresAt
                ON Sessions(ExpiresAt);
            """;

        command.ExecuteNonQuery();
    }
}