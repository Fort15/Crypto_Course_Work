using Crypto.Server.Models;
using Crypto.Server.Services;

namespace Crypto.Server.Endpoints;

public static class FileEndpoints
{
    public static void MapFileEndpoints(WebApplication app)
    {
        app.MapGet("/api/files", List);
        app.MapPost("/api/files", Upload);

        app.MapGet("/api/files/{id}", Download);
        app.MapDelete("/api/files/{id}", Delete);
    }

    private static IResult List(HttpRequest request, SessionService sessions, FileService files, int? page,  int? pageSize)
    {
        long? userId = sessions.GetUserId(request.Headers.Authorization.ToString());

        if (!userId.HasValue)
            return Results.Unauthorized();

        int currentPage = page ?? 1;
        int size = pageSize ?? 100;

        if (currentPage < 1 || size < 1 || size > 100)
        {
            return Results.BadRequest(new
            {
                message = "Invalid pagination parameters."
            });
        }

        long offset = (currentPage - 1L) * size;

        List<StoredFile> items = files.List(userId.Value, size + 1, offset);

        bool hasNextPage = items.Count > size;

        if (hasNextPage)
            items.RemoveAt(items.Count - 1);

        return Results.Ok(new
        {
            items,
            page = currentPage,
            pageSize = size,
            hasNextPage
        });
    }

    private static async Task<IResult> Upload(HttpRequest request, SessionService sessions, FileService files)
    {
        long? userId = sessions.GetUserId(request.Headers.Authorization.ToString());

        if (!userId.HasValue)
            return Results.Unauthorized();

        string name = request.Query["name"].ToString();

        if (string.IsNullOrWhiteSpace(name) || name.Length > 255 ||
            name.Contains('/') || name.Contains('\\') ||
            name.Any(char.IsControl) || name == "." || name == "..")
        {
            return Results.BadRequest(new
            {
                message = "Invalid file name."
            });
        }

        StoredFile file = await files.UploadAsync(
            userId.Value,
            name,
            request.Body,
            request.HttpContext.RequestAborted);

        return Results.Json(
            file,
            statusCode: StatusCodes.Status201Created);
    }

    private static IResult Download(string id, HttpRequest request, SessionService sessions, FileService files)
    {
        long? userId = sessions.GetUserId(request.Headers.Authorization.ToString());

        if (!userId.HasValue)
            return Results.Unauthorized();

        var result = files.OpenDownload(userId.Value, id);

        if (!result.HasValue)
            return Results.NotFound();

        var (file, stream) = result.Value;

        return Results.File(
            stream,
            contentType: "application/octet-stream",
            fileDownloadName: file.Name + ".enc");
    }

    private static IResult Delete(string id, HttpRequest request, SessionService sessions, FileService files)
    {
        long? userId = sessions.GetUserId(request.Headers.Authorization.ToString());

        if (!userId.HasValue)
            return Results.Unauthorized();

        bool deleted = files.Delete(userId.Value, id);

        if (!deleted)
            return Results.NotFound();

        return Results.NoContent();
    }
}