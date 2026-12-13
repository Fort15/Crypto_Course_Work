using System.Buffers.Binary;
using Crypto.Core.Interfaces;

namespace Crypto.Core.LOKI97;

public class Loki97Cipher : ISymmetricCipher
{
    private const int Rounds = 16;
    private const int WordSize = 64;

    private ulong[]? _roundKeys;

    public int BlockSize => 2 * WordSize / 8;

    public void SetKey(byte[] key)
    {
        _roundKeys = Loki97KeyExpander.ExpandKey(key);
    }

    public byte[] Encrypt(byte[] block)
    {
        if (block == null)
            throw new ArgumentNullException(nameof(block));

        if (block.Length != BlockSize)
            throw new ArgumentException("Invalid block size.", nameof(block));

        if (_roundKeys == null)
            throw new InvalidOperationException("Key has not been set.");

        ulong[] S = _roundKeys;

        ulong L = BinaryPrimitives.ReadUInt64BigEndian(block.AsSpan(0, 8));
        ulong R = BinaryPrimitives.ReadUInt64BigEndian(block.AsSpan(8, 8));

        unchecked
        {
            for (int i = 0; i < Rounds; i++)
            {
                ulong k1 = S[3 * i];
                ulong k2 = S[3 * i + 1];
                ulong k3 = S[3 * i + 2];

                ulong T = R + k1;

                ulong newR = L ^ Loki97RoundFunction.Apply(T, k2);
                ulong newL = T + k3;

                L = newL;
                R = newR;
            }
        }

        byte[] result = new byte[BlockSize];

        BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(0, 8), R);
        BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(8, 8), L);

        return result;
    }

    public byte[] Decrypt(byte[] block)
    {
        if (block == null)
            throw new ArgumentNullException(nameof(block));

        if (block.Length != BlockSize)
            throw new ArgumentException("Invalid block size.", nameof(block));

        if (_roundKeys == null)
            throw new InvalidOperationException("Key has not been set.");

        ulong R = BinaryPrimitives.ReadUInt64BigEndian(block.AsSpan(0, 8));
        ulong L = BinaryPrimitives.ReadUInt64BigEndian(block.AsSpan(8, 8));

        ulong[] S = _roundKeys;

        unchecked
        {
            for (int i = Rounds - 1; i >= 0; i--)
            {
                ulong k1 = S[3 * i];
                ulong k2 = S[3 * i + 1];
                ulong k3 = S[3 * i + 2];

                ulong T = L - k3;

                ulong newL = R ^ Loki97RoundFunction.Apply(T, k2);
                ulong newR = T - k1;

                L = newL;
                R = newR;
            }
        }

        byte[] result = new byte[BlockSize];

        BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(0, 8), L);
        BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(8, 8), R);

        return result;
    }
}