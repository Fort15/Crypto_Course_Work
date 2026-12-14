namespace Crypto.Client.Contracts;

public class LoginResponse
{
    public string Token { get; set; } = "";
    public long ExpiresAt { get; set; }
}