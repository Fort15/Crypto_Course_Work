using Crypto.Core.Contexts;
using Crypto.Core.Interfaces;
using Crypto.Core.RC6;
using Crypto.Core.LOKI97;
using RandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator;

namespace Crypto.Core.Files;

public static class FileEncryptionService
{
    private static ISymmetricCipher CreateCipher(CipherAlgorithm algorithm)
    {
        return algorithm switch
        {
            CipherAlgorithm.RC6 => new RC6Cipher(),
            CipherAlgorithm.LOKI97 => new Loki97Cipher(),
            _ => throw new NotSupportedException()
        };
    }

    private static byte[] GenerateIV(CipherMode mode)
    {
        byte[] iv = new byte[16];

        if (mode == CipherMode.ECB)
            return iv;

        if (mode == CipherMode.CTR)
        {
            RandomNumberGenerator.Fill(iv.AsSpan(0, 8));
            return iv;
        }

        RandomNumberGenerator.Fill(iv);

        if (mode == CipherMode.RandomDelta)
            iv[15] |= 1;

        return iv;
    }

    public static void Encrypt(string inputPath, string outputPath, byte[] key, CipherAlgorithm algorithm, CipherMode mode, PaddingMode padding)
    {
        using var input = new FileStream(
            inputPath,
            FileMode.Open,
            FileAccess.Read);

        byte[] iv = GenerateIV(mode);

        var header = new EncryptedFileHeader(algorithm, mode, padding, input.Length, iv);

        var cipher = CreateCipher(algorithm);

        var context = new CipherContext(
            cipher,
            key,
            mode,
            padding,
            mode == CipherMode.ECB ? null : iv);

        WriteNewFile(outputPath, output =>
        {
            header.Write(output);
            context.Encrypt(input, output);
        });
    }

    public static void Decrypt(string inputPath, string outputPath, byte[] key)
    {
        using var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read);

        EncryptedFileHeader header = EncryptedFileHeader.Read(input);

        var cipher = CreateCipher(header.Algorithm);

        var context = new CipherContext(
            cipher,
            key,
            header.Mode,
            header.Padding,
            header.Mode == CipherMode.ECB ? null : header.IV);

        WriteNewFile(outputPath, output =>
        {
            context.Decrypt(
                input, output, header.OriginalLength);
        });
    }

    private static void WriteNewFile(string outputPath, Action<FileStream> write)
    {
        var output = new FileStream(
            outputPath,
            FileMode.CreateNew,
            FileAccess.Write);

        try
        {
            using (output)
            {
                write(output);
            }
        }
        catch
        {
            try
            {
                File.Delete(outputPath);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }

            throw;
        }
    }
}
