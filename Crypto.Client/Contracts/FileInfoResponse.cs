namespace Crypto.Client.Contracts;

public class FileInfoResponse
{
    public string Id { get; set; } = "";
    public long UserId { get; set; }
    public string Name { get; set; } = "";
    public long Size { get; set; }
    public string Path { get; set; } = "";
}