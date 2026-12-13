using Crypto.Server.Data;
using Crypto.Server.Models;

namespace Crypto.Server.Services;

public class FileService
{
    private readonly FileRepository _repository;
    private readonly string _storagePath;

    public FileService(FileRepository repository, IWebHostEnvironment environment)
    {
        _repository = repository;

        _storagePath = Path.Combine(
            environment.ContentRootPath,
            "App_Data",
            "files");

        Directory.CreateDirectory(_storagePath);
    }

    public async Task<StoredFile> UploadAsync(long userId, string name, Stream input, CancellationToken cancellationToken)
    {
        string id = Guid.NewGuid().ToString("N");

        string userDirectory = Path.Combine(_storagePath, userId.ToString());

        Directory.CreateDirectory(userDirectory);

        string filePath = Path.Combine(userDirectory, id + ".enc");

        bool created = false;

        try
        {
            await using (var output = new FileStream(
                filePath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                65536,
                useAsync: true))
            {
                created = true;

                await input.CopyToAsync(output, cancellationToken);
            }

            var file = new StoredFile
            {
                Id = id,
                UserId = userId,
                Name = name,
                Size = new FileInfo(filePath).Length
            };

            _repository.Add(file);

            return file;
        }
        catch
        {
            if (created)
                File.Delete(filePath);

            throw;
        }
    }

    public List<StoredFile> List(long userId, int limit, long offset)
    {
        return _repository.ListByUser(userId, limit, offset);
    }

    public (StoredFile File, FileStream Stream)? OpenDownload(long userId, string id)
    {
        StoredFile? file = _repository.Find(userId, id);

        if (file == null)
            return null;

        string filePath = GetFilePath(file);

        try
        {
            var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read | FileShare.Delete,
                65536,
                useAsync: true);

            return (file, stream);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
    }

    public bool Delete(long userId, string id)
    {
        StoredFile? file = _repository.Find(userId, id);

        if (file == null)
            return false;

        string filePath = GetFilePath(file);

        try
        {
            File.Delete(filePath);
        }
        catch (DirectoryNotFoundException)
        {

        }

        return _repository.Delete(userId, id);
    }

    private string GetFilePath(StoredFile file)
    {
        return Path.Combine(_storagePath, file.UserId.ToString(), file.Id + ".enc");
    }
}