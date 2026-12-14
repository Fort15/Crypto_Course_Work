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

        string partPath = Path.Combine(userDirectory, id + ".part");
        string filePath = Path.Combine(userDirectory, id + ".enc");

        bool created = false;
        bool moved = false;

        try
        {
            await using (var output = new FileStream(
                partPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                65536,
                useAsync: true))
            {
                created = true;

                await input.CopyToAsync(output, cancellationToken);
            }

            cancellationToken.ThrowIfCancellationRequested();

            File.Move(partPath, filePath);
            moved = true;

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
            try
            {
                if (moved)
                {
                    if (_repository.Find(userId, id) == null)
                        File.Delete(filePath);
                }
                else if (created)
                {
                    File.Delete(partPath);
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Upload cleanup failed: {ex.Message}");
            }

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

    public void RecoverStorage()
    {
        RemoveOrphanFiles();
        RemoveMissingFileRecords();
    }

    private string GetFilePath(StoredFile file)
    {
        return Path.Combine(_storagePath, file.UserId.ToString(), file.Id + ".enc");
    }

    private void RemoveOrphanFiles()
    {
        foreach (string directory in Directory.EnumerateDirectories(_storagePath))
        {
            string directoryName = Path.GetFileName(directory);

            if (!long.TryParse(directoryName, out long userId) || userId <= 0 || directoryName != userId.ToString())
                continue;

            foreach (string path in Directory.EnumerateFiles(directory))
            {
                string id = Path.GetFileNameWithoutExtension(path);

                if (!Guid.TryParseExact(id, "N", out Guid guid) || id != guid.ToString("N"))
                    continue;

                string extension = Path.GetExtension(path);

                if (extension == ".part")
                {
                    File.Delete(path);
                    continue;
                }

                if (extension == ".enc" && _repository.Find(userId, id) == null)
                    File.Delete(path);
            }
        }
    }

    private void RemoveMissingFileRecords()
    {
        string afterId = "";
        const int batchSize = 100;

        while (true)
        {
            List<StoredFile> files = _repository.GetBatch(afterId, batchSize);

            if (files.Count == 0)
                break;

            foreach (StoredFile file in files)
            {
                string path = GetFilePath(file);

                try
                {
                    FileAttributes attributes = File.GetAttributes(path);

                    if ((attributes & FileAttributes.Directory) != 0)
                    {
                        throw new IOException("Expected a file, found a directory.");
                    }
                }
                catch (FileNotFoundException)
                {
                    _repository.Delete(file.UserId, file.Id);
                }
                catch (DirectoryNotFoundException)
                {
                    _repository.Delete(file.UserId, file.Id);
                }
            }

            afterId = files[files.Count - 1].Id;
        }
    }
}