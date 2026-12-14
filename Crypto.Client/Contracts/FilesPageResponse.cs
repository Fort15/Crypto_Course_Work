namespace Crypto.Client.Contracts;

public class FilesPageResponse
{
    public List<FileInfoResponse> Items { get; set; } = new();
    public int Page { get; set; }
    public int PageSize { get; set; }
    public bool HasNextPage { get; set; }
}