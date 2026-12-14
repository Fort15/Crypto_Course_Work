using Crypto.Client.Contracts;
using Crypto.Client.Services;
using System.Net;
using System.Text;
using System.Text.Json;
using Crypto.Core.Contexts;
using Crypto.Core.Files;

using RandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator;

const long maxUploadSize = 100L * 1024 * 1024;

string tempRoot = Path.Combine(Path.GetTempPath(), "CryptoCourseWork.Client");

Directory.CreateDirectory(tempRoot);

string lockPath = Path.Combine(tempRoot, "client.lock");

FileStream clientLock;

try
{
    clientLock = new FileStream(
        lockPath,
        FileMode.OpenOrCreate,
        FileAccess.ReadWrite,
        FileShare.None);
}
catch (IOException)
{
    Console.WriteLine("Cannot lock client storage. Another client may be running.");
    return;
}

using var heldLock = clientLock;

CleanupTempDirectories(tempRoot);

string serverUrl = Environment.GetEnvironmentVariable("CRYPTO_SERVER_URL") ?? "https://localhost:7255";

if (!Uri.TryCreate(serverUrl, UriKind.Absolute, out Uri? serverUri) || serverUri.Scheme != Uri.UriSchemeHttps)
{
    Console.WriteLine("Invalid server URL.");
    return;
}

using var httpClient = new HttpClient
{
    BaseAddress = serverUri,
    Timeout = TimeSpan.FromMinutes(5)
};

var api = new ApiClient(httpClient);

while (true)
{
    Console.WriteLine();
    Console.WriteLine("========== CRYPTO STORAGE ==========");

    if (!api.IsLoggedIn)
    {
        Console.WriteLine("1. Register");
        Console.WriteLine("2. Login");
        Console.WriteLine("0. Exit");
    }
    else
    {
        Console.WriteLine("1. Account information");
        Console.WriteLine("2. Logout");
        Console.WriteLine("3. List files");
        Console.WriteLine("4. Upload file");
        Console.WriteLine("5. Download file");
        Console.WriteLine("6. Delete file");
        Console.WriteLine("0. Exit");
    }

    Console.Write("Select option: ");
    string? choice = Console.ReadLine();

    if (choice == null || choice == "0")
        break;

    try
    {
        if (!api.IsLoggedIn)
        {
            switch (choice)
            {
                case "1":
                    {
                        var (login, password) = ReadCredentials();

                        await api.RegisterAsync(login, password);

                        Console.WriteLine("Registration successful.");
                        break;
                    }

                case "2":
                    {
                        var (login, password) = ReadCredentials();

                        await api.LoginAsync(login, password);

                        Console.WriteLine("Login successful.");
                        break;
                    }

                default:
                    Console.WriteLine("Invalid option.");
                    break;
            }
        }
        else
        {
            switch (choice)
            {
                case "1":
                    {
                        long userId = await api.GetUserIdAsync();

                        Console.WriteLine($"User ID: {userId}");
                        break;
                    }

                case "2":
                    api.Logout();
                    Console.WriteLine("Logged out.");
                    break;

                case "3":
                    await ShowFilesAsync(api);
                    break;

                case "4":
                    await UploadFileAsync(api, tempRoot);
                    break;

                case "5":
                    await DownloadFileAsync(api, tempRoot);
                    break;

                case "6":
                    await DeleteFileAsync(api);
                    break;

                default:
                    Console.WriteLine("Invalid option.");
                    break;
            }
        }
    }
    catch (HttpRequestException ex)
    {
        if (ex.StatusCode == HttpStatusCode.Unauthorized)
        {
            if (api.IsLoggedIn)
                Console.WriteLine("Session expired or invalid.");
            else
                Console.WriteLine("Wrong login or password.");

            api.Logout();
        }
        else if (ex.StatusCode == HttpStatusCode.NotFound)
        {
            Console.WriteLine("File not found.");
        }
        else
        {
            Console.WriteLine(ex.Message);
        }
    }
    catch (OperationCanceledException)
    {
        Console.WriteLine("Request timed out or was canceled.");
    }
    catch (JsonException)
    {
        Console.WriteLine("Invalid JSON response from server.");
    }
    catch (InvalidDataException ex)
    {
        Console.WriteLine(ex.Message);
    }
    catch (FormatException)
    {
        Console.WriteLine("Invalid hexadecimal key.");
    }
    catch (ArgumentException ex)
    {
        Console.WriteLine(ex.Message);
    }
    catch (UnauthorizedAccessException)
    {
        Console.WriteLine("Access to file denied.");
    }
    catch (IOException ex)
    {
        Console.WriteLine($"File error: {ex.Message}");
    }
    catch (NotSupportedException ex)
    {
        Console.WriteLine(ex.Message);
    }
}

static (string Login, string Password) ReadCredentials()
{
    Console.Write("Login: ");
    string login = Console.ReadLine() ?? "";

    Console.Write("Password: ");
    string password = ReadPassword();

    return (login, password);
}

static string ReadPassword()
{
    if (Console.IsInputRedirected)
        return Console.ReadLine() ?? "";

    var password = new StringBuilder();

    while (true)
    {
        ConsoleKeyInfo key = Console.ReadKey(true);

        if (key.Key == ConsoleKey.Enter)
        {
            Console.WriteLine();
            return password.ToString();
        }

        if (key.Key == ConsoleKey.Backspace)
        {
            if (password.Length > 0)
            {
                password.Length--;
                Console.Write("\b \b");
            }
        }
        else if (!char.IsControl(key.KeyChar))
        {
            password.Append(key.KeyChar);
            Console.Write("*");
        }
    }
}

static async Task ShowFilesAsync(ApiClient api)
{
    int page = 1;
    const int pageSize = 10;

    while (true)
    {
        FilesPageResponse result = await api.ListFilesAsync(page, pageSize);

        Console.WriteLine();
        Console.WriteLine("========== YOUR FILES ==========");
        Console.WriteLine($"Page: {result.Page}");

        if (result.Items.Count == 0)
        {
            Console.WriteLine("No files on this page.");
        }
        else
        {
            for (int i = 0; i < result.Items.Count; i++)
            {
                FileInfoResponse file = result.Items[i];

                Console.WriteLine();
                Console.WriteLine($"{i + 1}. {file.Name}");
                Console.WriteLine($"   ID: {file.Id}");
                Console.WriteLine($"   Path: {file.Path}");
                Console.WriteLine($"   Size: {file.Size} bytes");
            }
        }

        Console.WriteLine();

        if (result.HasNextPage)
            Console.WriteLine("N. Next page");

        if (page > 1)
            Console.WriteLine("P. Previous page");

        Console.WriteLine("0. Back");

        Console.Write("Select option: ");
        string? choice = Console.ReadLine();

        if (choice == null || choice == "0")
            return;

        switch (choice.ToUpperInvariant())
        {
            case "N" when result.HasNextPage && page < int.MaxValue:
                page++;
                break;

            case "P" when page > 1:
                page--;
                break;

            default:
                Console.WriteLine("Invalid option.");
                break;
        }
    }
}

static T SelectEnum<T>(string title) where T : struct, Enum
{
    T[] values = Enum.GetValues<T>();

    Console.WriteLine();
    Console.WriteLine(title);

    for (int i = 0; i < values.Length; i++)
        Console.WriteLine($"{i + 1}. {values[i]}");

    Console.Write("Select option: ");

    if (!int.TryParse(Console.ReadLine(), out int choice) || choice < 1 || choice > values.Length)
        throw new ArgumentException("Invalid option.");

    return values[choice - 1];
}

static byte[] ReadEncryptionKey()
{
    Console.WriteLine();
    Console.WriteLine("Select key size:");
    Console.WriteLine("1. 128 bits");
    Console.WriteLine("2. 192 bits");
    Console.WriteLine("3. 256 bits");

    Console.Write("Select option: ");

    int keySize = Console.ReadLine() switch
    {
        "1" => 16,
        "2" => 24,
        "3" => 32,
        _ => throw new ArgumentException(
            "Invalid key size.")
    };

    Console.WriteLine();
    Console.WriteLine("1. Generate random key");
    Console.WriteLine("2. Enter key manually");

    Console.Write("Select option: ");
    string? choice = Console.ReadLine();

    if (choice == "1")
    {
        byte[] key = RandomNumberGenerator.GetBytes(keySize);

        Console.WriteLine();
        Console.WriteLine("Generated key:");
        Console.WriteLine(Convert.ToHexString(key));
        Console.WriteLine("Save this key. It is required for decryption.");

        return key;
    }

    if (choice == "2")
    {
        Console.Write($"Enter key ({keySize * 2} hex characters): ");

        string hex = ReadPassword();

        if (hex.Length != keySize * 2)
            throw new ArgumentException("Invalid key length.");

        return Convert.FromHexString(hex);
    }

    throw new ArgumentException("Invalid option.");
}

static async Task UploadFileAsync(ApiClient api, string tempRoot)
{
    Console.Write("Enter file path: ");

    string inputPath = (Console.ReadLine() ?? "").Trim().Trim('"');

    if (!File.Exists(inputPath))
    {
        Console.WriteLine("File not found.");
        return;
    }

    string name = Path.GetFileName(inputPath);

    CipherAlgorithm algorithm = SelectEnum<CipherAlgorithm>("Select algorithm:");

    CipherMode mode = SelectEnum<CipherMode>("Select cipher mode:");

    PaddingMode padding = SelectEnum<PaddingMode>("Select padding:");

    long originalLength = new FileInfo(inputPath).Length;

    const int blockSize = 16;

    long paddingLength = blockSize - originalLength % blockSize;

    if (padding == PaddingMode.Zeros && paddingLength == blockSize)
    {
        paddingLength = 0;
    }

    if (originalLength > maxUploadSize - EncryptedFileHeader.HeaderSize - paddingLength)
    {
        Console.WriteLine($"Encrypted file exceeds {maxUploadSize} MiB.");
        return;
    }

    byte[] key = ReadEncryptionKey();

    DirectoryInfo tempDirectory = CreateOperationDirectory(tempRoot);

    string encryptedPath = Path.Combine(tempDirectory.FullName, "encrypted.enc");

    try
    {
        Console.WriteLine("Encrypting file...");

        FileEncryptionService.Encrypt(
            inputPath,
            encryptedPath,
            key,
            algorithm,
            mode,
            padding);

        const long maxUploadSize = 100L * 1024 * 1024;

        if (new FileInfo(encryptedPath).Length > maxUploadSize)
        {
            throw new InvalidDataException("Encrypted file exceeds 100 MiB.");
        }

        Console.WriteLine("Uploading file...");

        FileInfoResponse file = await api.UploadAsync(encryptedPath, name);

        Console.WriteLine("File uploaded successfully.");
        Console.WriteLine($"ID: {file.Id}");
        Console.WriteLine($"Name: {file.Name}");
        Console.WriteLine($"Path: {file.Path}");
        Console.WriteLine($"Size: {file.Size} bytes");
    }
    finally
    {
        try
        {
            tempDirectory.Delete(true);
        }
        catch (IOException)
        {
            Console.WriteLine("Could not remove temporary directory.");
        }
        catch (UnauthorizedAccessException)
        {
            Console.WriteLine("Could not remove temporary directory.");
        }
    }
}

static byte[] ReadDecryptionKey()
{
    Console.Write("Enter decryption key (HEX): ");

    string hex = ReadPassword();

    if (hex.Length != 32 && hex.Length != 48 && hex.Length != 64)
        throw new ArgumentException("Key must be 128, 192 or 256 bits.");

    return Convert.FromHexString(hex);
}

static async Task DownloadFileAsync(ApiClient api, string tempRoot)
{
    Console.Write("Enter file ID: ");
    string id = (Console.ReadLine() ?? "").Trim();

    if (!Guid.TryParseExact(id, "N", out _))
    {
        Console.WriteLine("Invalid file ID.");
        return;
    }

    Console.Write("Enter output directory: ");

    string outputDirectory = (Console.ReadLine() ?? "").Trim().Trim('"');

    if (!Directory.Exists(outputDirectory))
    {
        Console.WriteLine("Directory does not exist.");
        return;
    }

    byte[] key = ReadDecryptionKey();

    DirectoryInfo tempDirectory = CreateOperationDirectory(tempRoot);

    string encryptedPath = Path.Combine(tempDirectory.FullName, "encrypted.enc");
    string decryptedPath = Path.Combine(tempDirectory.FullName, "decrypted.tmp");

    try
    {
        Console.WriteLine("Downloading file...");

        string name = await api.DownloadAsync(id, encryptedPath);

        if (string.IsNullOrWhiteSpace(name) || name != Path.GetFileName(name) ||
            name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || name == "." || name == "..")
        {
            throw new InvalidDataException("Invalid file name.");
        }

        string outputPath = Path.GetFullPath(Path.Combine(outputDirectory, name));

        if (File.Exists(outputPath))
        {
            Console.WriteLine("Output file already exists.");
            return;
        }

        Console.WriteLine("Decrypting file...");

        FileEncryptionService.Decrypt(
            encryptedPath,
            decryptedPath,
            key);

        File.Move(decryptedPath, outputPath);

        Console.WriteLine("File downloaded and decrypted successfully.");

        Console.WriteLine($"Saved to: {outputPath}");
    }
    finally
    {
        try
        {
            tempDirectory.Delete(true);
        }
        catch (IOException)
        {
            Console.WriteLine(
                "Could not remove temporary directory.");
        }
        catch (UnauthorizedAccessException)
        {
            Console.WriteLine(
                "Could not remove temporary directory.");
        }
    }
}

static async Task DeleteFileAsync(ApiClient api)
{
    Console.Write("Enter file ID: ");
    string id = (Console.ReadLine() ?? "").Trim();

    if (!Guid.TryParseExact(id, "N", out _))
    {
        Console.WriteLine("Invalid file ID.");
        return;
    }

    Console.Write("Delete this file? (y/n): ");

    string? answer = Console.ReadLine();

    if (!string.Equals(answer, "y", StringComparison.OrdinalIgnoreCase))
    {
        Console.WriteLine("Deletion canceled.");
        return;
    }

    await api.DeleteAsync(id);

    Console.WriteLine("File deleted successfully.");
}

static void CleanupTempDirectories(string tempRoot)
{
    foreach (string directory in Directory.EnumerateDirectories(tempRoot))
    {
        string name = Path.GetFileName(directory);

        if (!Guid.TryParseExact(name, "N", out _))
            continue;

        try
        {
            Directory.Delete(directory, true);
        }
        catch (IOException ex)
        {
            Console.WriteLine(
                $"Temporary cleanup failed: {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            Console.WriteLine(
                $"Temporary cleanup failed: {ex.Message}");
        }
    }
}

static DirectoryInfo CreateOperationDirectory(string tempRoot)
{
    string path = Path.Combine(tempRoot, Guid.NewGuid().ToString("N"));
    return Directory.CreateDirectory(path);
}