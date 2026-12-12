using Crypto.Core.Interfaces;
using System.Buffers.Binary;

namespace Crypto.Core.RC6;

public class RC6Cipher : ISymmetricCipher
{
    private const int Rounds = 20;
    private const int WordSize = 32;
    private static readonly int LogWordSize = (int)Math.Log2(WordSize);

    private const uint P = 0xB7E15163;
    private const uint Q = 0x9E3779B9;

    private uint[]? _roundKeys;

    public int BlockSize => 4 * WordSize / 8;

    public void SetKey(byte[] key)
    {
        if (key == null)
            throw new ArgumentNullException(nameof(key));

        if (key.Length != 16 && key.Length != 24 && key.Length != 32)
            throw new ArgumentException("Key must be 16, 24 or 32 bytes long.",nameof(key));

        int c = key.Length / 4;
        uint[] L = new uint[c];
        for (int i = 0; i < c; i++)
            L[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(i * 4, 4));

        uint[] S = new uint[2 * Rounds + 4];
        S[0] = P;
        for (int i = 1; i < S.Length; i++)
            S[i] = unchecked(S[i - 1] + Q);

        uint A = 0;
        uint B = 0;

        int iIndex = 0;
        int jIndex = 0;
        int v = 3 * Math.Max(c, S.Length);

        unchecked
        {
            for (int k = 0; k < v; k++)
            {
                A = S[iIndex] = RotateLeft(S[iIndex] + A + B, 3);
                B = L[jIndex] = RotateLeft(L[jIndex] + A + B, A + B);

                iIndex = (iIndex + 1) % S.Length;
                jIndex = (jIndex + 1) % c;
            }
        }

        _roundKeys = S;
    }

    public byte[] Encrypt(byte[] block)
    {
        if (block == null)
            throw new ArgumentNullException(nameof(block));

        if (block.Length != BlockSize)
            throw new ArgumentException("Invalid block size.", nameof(block));

        if (_roundKeys == null)
            throw new InvalidOperationException("Key has not been set.");

        uint[] S = _roundKeys;

        uint A = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(0, 4));
        uint B = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(4, 4));
        uint C = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(8, 4));
        uint D = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(12, 4));

        unchecked
        {
            B += S[0];
            D += S[1];

            for (int i = 1; i <= Rounds; i++)
            {
                uint t = RotateLeft(F(B), (uint)LogWordSize);
                uint u = RotateLeft(F(D), (uint)LogWordSize);

                A = RotateLeft(A ^ t, u) + S[2 * i];
                C = RotateLeft(C ^ u, t) + S[2 * i + 1];

                (A, B, C, D) = (B, C, D, A);
            }

            A += S[2 * Rounds + 2];
            C += S[2 * Rounds + 3];
        }

        byte[] result = new byte[BlockSize];

        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(0, 4), A);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4, 4), B);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(8, 4), C);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(12, 4), D);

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

        uint[] S = _roundKeys;

        uint A = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(0, 4));
        uint B = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(4, 4));
        uint C = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(8, 4));
        uint D = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(12, 4));

        unchecked
        {
            C -= S[2 * Rounds + 3];
            A -= S[2 * Rounds + 2];

            for (int i = Rounds; i >= 1; i--)
            {
                (A, B, C, D) = (D, A, B, C);

                uint u = RotateLeft(F(D), (uint)LogWordSize);
                uint t = RotateLeft(F(B), (uint)LogWordSize);

                C = RotateRight(C - S[2 * i + 1], t) ^ u;
                A = RotateRight(A - S[2 * i], u) ^ t;
            }

            D -= S[1];
            B -= S[0];
        }

        byte[] result = new byte[BlockSize];

        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(0, 4), A);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4, 4), B);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(8, 4), C);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(12, 4), D);

        return result;
    }

    private static uint RotateLeft(uint value, uint shift)
    {
        int n = (int)(shift % WordSize);
        return (value << n) | (value >> (WordSize - n));
    }

    private static uint RotateRight(uint value, uint shift)
    {
        int n = (int)(shift % WordSize);
        return (value >> n) | (value << (WordSize - n));
    }

    private static uint F(uint x)
    {
        return unchecked(x * (2 * x + 1));
    }
}