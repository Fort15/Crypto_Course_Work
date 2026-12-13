using System.Buffers.Binary;
using System.Text;
using Crypto.Core.Contexts;

namespace Crypto.Core.Files;

public class EncryptedFileHeader
{
    public const int HeaderSize = 32;
    private const byte Version = 1;

    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("CRYP");

    public CipherAlgorithm Algorithm { get; }
    public CipherMode Mode { get; }
    public PaddingMode Padding { get; }
    public long OriginalLength { get; }
    public byte[] IV { get; }

    public EncryptedFileHeader(CipherAlgorithm algorithm, CipherMode mode, PaddingMode padding, long originalLength, byte[] iv)
    {
        if (!Enum.IsDefined(algorithm))
            throw new ArgumentOutOfRangeException(nameof(algorithm));

        if (!Enum.IsDefined(mode))
            throw new ArgumentOutOfRangeException(nameof(mode));

        if (!Enum.IsDefined(padding))
            throw new ArgumentOutOfRangeException(nameof(padding));

        if (originalLength < 0)
            throw new ArgumentOutOfRangeException(nameof(originalLength));

        if (iv == null || iv.Length != 16)
            throw new ArgumentException("IV must be 16 bytes.");

        Algorithm = algorithm;
        Mode = mode;
        Padding = padding;
        OriginalLength = originalLength;
        IV = (byte[])iv.Clone();
    }

    public void Write(Stream stream)
    {
        byte[] buffer = new byte[HeaderSize];

        Magic.CopyTo(buffer, 0);

        buffer[4] = Version;
        buffer[5] = (byte)Algorithm;
        buffer[6] = (byte)Mode;
        buffer[7] = (byte)Padding;

        BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(8, 8), OriginalLength);

        IV.CopyTo(buffer, 16);

        stream.Write(buffer);
    }

    public static EncryptedFileHeader Read(Stream stream)
    {
        byte[] buffer = new byte[HeaderSize];

        stream.ReadExactly(buffer, 0, HeaderSize);

        if (!buffer.AsSpan(0, 4).SequenceEqual(Magic))
            throw new InvalidDataException("Unknown file format.");

        if (buffer[4] != Version)
            throw new InvalidDataException("Unsupported file version.");

        CipherAlgorithm algorithm = (CipherAlgorithm)buffer[5];
        CipherMode mode = (CipherMode)buffer[6];
        PaddingMode padding = (PaddingMode)buffer[7];

        long originalLength =BinaryPrimitives.ReadInt64LittleEndian(buffer.AsSpan(8, 8));

        byte[] iv = buffer[16..32];

        return new EncryptedFileHeader(algorithm, mode, padding, originalLength, iv);
    }
}