namespace Crypto.Server.Models;

public class User
{
    public long Id { get; set; }
    public string Login { get; set; } = "";
    public byte[] PasswordHash { get; set; } = Array.Empty<byte>();
    public byte[] Salt { get; set; } = Array.Empty<byte>();
    public int Iterations { get; set; }
}