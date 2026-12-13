using Crypto.Core.LOKI97;
using Xunit;

namespace Crypto.Tests;

public class Loki97Tests
{
    [Fact]
    public void TestKnownVector()
    {
        byte[] key = Convert.FromHexString(
            "000102030405060708090A0B0C0D0E0F" +
            "101112131415161718191A1B1C1D1E1F");

        byte[] plaintext = Convert.FromHexString(
            "000102030405060708090A0B0C0D0E0F");

        byte[] ciphertext = Convert.FromHexString(
            "75080E359F10FE640144B35C57128DAD");

        var cipher = new Loki97Cipher();

        cipher.SetKey(key);

        byte[] encrypted = cipher.Encrypt(plaintext);
        byte[] decrypted = cipher.Decrypt(ciphertext);

        Assert.Equal(ciphertext, encrypted);
        Assert.Equal(plaintext, decrypted);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void TestRoundTrip(int keySize)
    {
        byte[] key = new byte[keySize];

        for (int i = 0; i < key.Length; i++)
            key[i] = (byte)i;

        byte[] plaintext = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");

        var cipher = new Loki97Cipher();

        cipher.SetKey(key);

        byte[] encrypted = cipher.Encrypt(plaintext);
        byte[] decrypted = cipher.Decrypt(encrypted);

        Assert.Equal(plaintext, decrypted);
    }
}