using Crypto.Server.Contracts;
using Crypto.Server.Data;
using Crypto.Server.Services;
using Microsoft.Win32;
using Crypto.Server.Models;

namespace Crypto.Server.Endpoints;

public static class AuthEndpoints
{
    public static void MapAuthEndpoints(WebApplication app)
    {
        app.MapPost("/api/auth/register", Register);
        app.MapPost("/api/auth/login", Login);
        app.MapGet("/api/auth/me", Me);
    }

    private static IResult Register(RegisterRequest request, UserRepository users)
    {
        string? login = request.Login;
        string? password = request.Password;

        if (login == null || login.Length < 3 || login.Length > 32)
        {
            return Results.BadRequest(new
            {
                message = "Login must be 3-32 characters long."
            });
        }

        if (password == null || password.Length < 15 || password.Length > 128)
        {
            return Results.BadRequest(new
            {
                message = "Password must be 15-128 characters long."
            });
        }

        var (hash, salt, iterations) = PasswordHasher.Hash(password);

        bool created = users.TryCreate(login, hash, salt, iterations);

        if (!created)
        {
            return Results.Conflict(new
            {
                message = "Login already exists."
            });
        }

        return Results.Json(
            new { message = "User registered." },
            statusCode: StatusCodes.Status201Created);
    }

    private static IResult Login(LoginRequest request, UserRepository users, SessionService sessions)
    {
        string? login = request.Login;
        string? password = request.Password;

        if (login == null || login.Length < 3 || login.Length > 32 ||
            password == null || password.Length < 15 || password.Length > 128)
        {
            return Results.BadRequest(new
            {
                message = "Invalid login or password format."
            });
        }

        User? user = users.FindByLogin(login);

        if (user == null)
            return Results.Unauthorized();

        bool valid = PasswordHasher.Verify(password, user.PasswordHash, user.Salt, user.Iterations);

        if (!valid)
            return Results.Unauthorized();

        var (token, expiresAt) = sessions.Create(user.Id);

        return Results.Ok(new
        {
            token,
            expiresAt
        });
    }

    private static IResult Me(HttpRequest request, SessionService sessions)
    {
        string authorization = request.Headers.Authorization.ToString();

        long? userId = sessions.GetUserId(authorization);

        if (!userId.HasValue)
            return Results.Unauthorized();

        return Results.Ok(new
        {
            userId = userId.Value
        });
    }
}