namespace Crypto.Server.Contracts;

public class RegisterRequest
{
    public string? Login { get; set; }
    public string? Password { get; set; }
}