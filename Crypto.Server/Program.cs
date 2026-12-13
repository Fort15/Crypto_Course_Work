using Crypto.Server.Data;
using Crypto.Server.Endpoints;
using Crypto.Server.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton(new Database(builder.Environment.ContentRootPath));
builder.Services.AddSingleton<UserRepository>();
builder.Services.AddSingleton<SessionService>();

var app = builder.Build();

var database = app.Services.GetRequiredService<Database>();

database.Initialize();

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

app.Run();