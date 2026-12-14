using System.Net.Http.Headers;
using System.Net.Http.Json;
using Crypto.Client.Contracts;
using System.Text.Json;

namespace Crypto.Client.Services;

public class ApiClient
{
    private readonly HttpClient _client;

    public ApiClient(HttpClient client)
    {
        _client = client;
    }

    public bool IsLoggedIn => _client.DefaultRequestHeaders.Authorization != null;

    public async Task RegisterAsync(string login, string password)
    {
        using var response = await _client.PostAsJsonAsync(
            "/api/auth/register",
            new
            {
                login,
                password
            });

        await CheckResponseAsync(response);
    }

    public async Task<LoginResponse> LoginAsync(string login, string password)
    {
        using var response = await _client.PostAsJsonAsync(
            "/api/auth/login",
            new
            {
                login,
                password
            });

        await CheckResponseAsync(response);

        LoginResponse? result = await response.Content.ReadFromJsonAsync<LoginResponse>();

        if (result == null || string.IsNullOrWhiteSpace(result.Token))
        {
            throw new InvalidDataException("Invalid login response.");
        }

        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", result.Token);

        return result;
    }

    public async Task<long> GetUserIdAsync()
    {
        using var response = await _client.GetAsync("/api/auth/me");

        await CheckResponseAsync(response);

        MeResponse? result = await response.Content.ReadFromJsonAsync<MeResponse>();

        if (result == null || result.UserId <= 0)
        {
            throw new InvalidDataException("Invalid user response.");
        }

        return result.UserId;
    }

    public void Logout()
    {
        _client.DefaultRequestHeaders.Authorization = null;
    }

    public async Task<FilesPageResponse> ListFilesAsync(int page, int pageSize)
    {
        using var response = await _client.GetAsync($"/api/files?page={page}&pageSize={pageSize}");

        await CheckResponseAsync(response);

        FilesPageResponse? result = await response.Content.ReadFromJsonAsync<FilesPageResponse>();

        if (result == null || result.Items == null)
            throw new InvalidDataException("Invalid files response.");

        return result;
    }

    public async Task<FileInfoResponse> UploadAsync(string filePath, string name)
    {
        using var stream = File.OpenRead(filePath);

        using var content = new StreamContent(stream);

        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        string encodedName = Uri.EscapeDataString(name);

        using var response = await _client.PostAsync($"/api/files?name={encodedName}", content);

        await CheckResponseAsync(response);

        FileInfoResponse? result = await response.Content.ReadFromJsonAsync<FileInfoResponse>();

        if (result == null || string.IsNullOrWhiteSpace(result.Id))
            throw new InvalidDataException("Invalid upload response.");

        return result;
    }

    public async Task<string> DownloadAsync(string id, string outputPath)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(5));

        CancellationToken token = cts.Token;

        using var response = await _client.GetAsync($"/api/files/{Uri.EscapeDataString(id)}", HttpCompletionOption.ResponseHeadersRead, token);

        await CheckResponseAsync(response, token);

        var disposition = response.Content.Headers.ContentDisposition;

        string? name = disposition?.FileNameStar ?? disposition?.FileName?.Trim('"');

        if (string.IsNullOrWhiteSpace(name) || !name.EndsWith(".enc", StringComparison.Ordinal))
            throw new InvalidDataException("Invalid file name.");

        using var input = await response.Content.ReadAsStreamAsync(token);

        await using var output = new FileStream(
            outputPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            65536,
            useAsync: true);

        await input.CopyToAsync(output, token);

        return name[..^4];
    }

    public async Task DeleteAsync(string id)
    {
        using var response = await _client.DeleteAsync($"/api/files/{Uri.EscapeDataString(id)}");

        await CheckResponseAsync(response);
    }

    private static async Task CheckResponseAsync(HttpResponseMessage response, CancellationToken cancellationToken = default)
    {
        if (response.IsSuccessStatusCode)
            return;

        string message = $"Request failed: {(int)response.StatusCode}";

        try
        {
            ErrorResponse? error = await response.Content.ReadFromJsonAsync<ErrorResponse>(cancellationToken: cancellationToken);

            if (!string.IsNullOrWhiteSpace(error?.Message))
                message = error.Message;
        }
        catch (JsonException)
        {

        }
        catch (NotSupportedException)
        {

        }

        throw new HttpRequestException(message, null, response.StatusCode);
    }
}