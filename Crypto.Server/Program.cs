using Crypto.Server.Data;
using Crypto.Server.Endpoints;
using Crypto.Server.Services;

var builder = WebApplication.CreateBuilder(args);


builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxRequestBodySize = 100 * 1024 * 1024;
});

builder.Services.AddSingleton(new Database(builder.Environment.ContentRootPath));
builder.Services.AddSingleton<UserRepository>();
builder.Services.AddSingleton<SessionService>();
builder.Services.AddSingleton<FileRepository>();
builder.Services.AddSingleton<FileService>();

var app = builder.Build();

string lockPath = Path.Combine(
    builder.Environment.ContentRootPath,
    "App_Data",
    "storage.lock");

using var storageLock = new FileStream(
    lockPath,
    FileMode.OpenOrCreate,
    FileAccess.ReadWrite,
    FileShare.None);

var database = app.Services.GetRequiredService<Database>();

database.Initialize();

var fileService = app.Services.GetRequiredService<FileService>();
fileService.RecoverStorage();

app.UseHttpsRedirection();

app.MapGet("/", () => "Crypto Server is running");

app.MapGet("/api/health", () =>
{
    return Results.Ok(new
    {
        status = "ok",
        service = "Crypto.Server"
    });
});

AuthEndpoints.MapAuthEndpoints(app);
FileEndpoints.MapFileEndpoints(app);

app.Run();