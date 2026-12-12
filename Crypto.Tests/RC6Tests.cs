using Crypto.Core.RC6;
using Xunit;

namespace Crypto.Tests;

public class RC6Tests
{
    [Theory]

    // 128-bit key
    [InlineData(
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        "8FC3A53656B1F778C129DF4E9848A41E")]

    [InlineData(
        "0123456789ABCDEF0112233445566778",
        "02132435465768798A9BACBDCEDFE0F1",
        "524E192F4715C6231F51F6367EA43F18")]

    // 192-bit key
    [InlineData(
        "000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000",
        "6CD61BCB190B30384E8A3F168690AE82")]

    [InlineData(
        "0123456789ABCDEF0112233445566778899AABBCCDDEEFF0",
        "02132435465768798A9BACBDCEDFE0F1",
        "688329D019E505041E52E92AF95291D4")]

    // 256-bit key
    [InlineData(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000",
        "8F5FBD0510D15FA893FA3FDA6E857EC2")]

    [InlineData(
        "0123456789ABCDEF0112233445566778899AABBCCDDEEFF01032547698BADCFE",
        "02132435465768798A9BACBDCEDFE0F1",
        "C8241816F0D7E48920AD16A1674E5D48")]

    public void TestKnownVectors(
        string keyHex,
        string plaintextHex,
        string ciphertextHex)
    {
        byte[] key = Convert.FromHexString(keyHex);
        byte[] plaintext = Convert.FromHexString(plaintextHex);
        byte[] ciphertext = Convert.FromHexString(ciphertextHex);

        var cipher = new RC6Cipher();

        cipher.SetKey(key);

        byte[] encrypted = cipher.Encrypt(plaintext);
        byte[] decrypted = cipher.Decrypt(ciphertext);

        Assert.Equal(ciphertext, encrypted);
        Assert.Equal(plaintext, decrypted);
    }
}