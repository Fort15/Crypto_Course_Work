using Crypto.Core.Contexts;
using Crypto.Core.Files;
using Xunit;

namespace Crypto.Tests;

public class FileEncryptionTests
{
    public static IEnumerable<object[]> GetTestCases()
    {
        foreach (var algorithm in Enum.GetValues<CipherAlgorithm>())
        {
            foreach (var mode in Enum.GetValues<CipherMode>())
            {
                foreach (var padding in Enum.GetValues<PaddingMode>())
                {
                    yield return new object[]
                    {
                        algorithm, mode, padding
                    };
                }
            }
        }
    }

    [Theory]
    [MemberData(nameof(GetTestCases))]
    public void TestFileRoundTrip(CipherAlgorithm algorithm, CipherMode mode, PaddingMode padding)
    {
        byte[] key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");

        int[] sizes = padding switch
        {
            PaddingMode.Zeros =>
                new[] { 0, 1, 16, 19, 65539 },

            PaddingMode.PKCS7 =>
                new[] { 0, 1, 16, 19, 65536, 65539 },

            _ => new[] { 0, 1, 16, 19 }
        };

        string directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());

        Directory.CreateDirectory(directory);

        try
        {
            foreach (int size in sizes)
            {
                byte[] original = new byte[size];

                for (int i = 0; i < size; i++)
                    original[i] = (byte)(i % 256);

                if (size >= 2)
                {
                    original[size - 1] = 0;
                    original[size - 2] = 0;
                }

                string inputPath = Path.Combine(directory, $"original_{size}.bin");

                string encryptedPath = Path.Combine(directory, $"encrypted_{size}.bin");

                string decryptedPath = Path.Combine(directory, $"decrypted_{size}.bin");

                File.WriteAllBytes(inputPath, original);

                FileEncryptionService.Encrypt(
                    inputPath,
                    encryptedPath,
                    key,
                    algorithm,
                    mode,
                    padding);

                FileEncryptionService.Decrypt(
                    encryptedPath,
                    decryptedPath,
                    key);

                byte[] restored = File.ReadAllBytes(decryptedPath);

                Assert.Equal(original, restored);
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}