namespace Crypto.Server.Models;

public class StoredFile
{
    public string Id { get; set; } = "";
    public long UserId { get; set; }
    public string Name { get; set; } = "";
    public long Size { get; set; }

    public string Path => $"/files/{UserId}/{Id}.enc";
}