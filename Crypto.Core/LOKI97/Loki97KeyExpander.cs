using System.Buffers.Binary;

namespace Crypto.Core.LOKI97;

public static class Loki97KeyExpander
{
    private const int Rounds = 16;
    private const ulong Delta = 0x9E3779B97F4A7C15UL;
    public static ulong[] ExpandKey(byte[] key)
    {
        if (key == null)
            throw new ArgumentNullException(nameof(key));

        if (key.Length != 16 && key.Length != 24 && key.Length != 32)
            throw new ArgumentException("Key must be 16, 24 or 32 bytes long.", nameof(key));

        ulong K4 = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(0, 8));
        ulong K3 = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(8, 8));

        ulong K2, K1;

        if (key.Length == 32)
        {
            K2 = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(16, 8));
            K1 = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(24, 8));
        }
        else if (key.Length == 24)
        {
            K2 = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(16, 8));
            K1 = Loki97RoundFunction.Apply(K4, K3);
        }
        else
        {
            K2 = Loki97RoundFunction.Apply(K3, K4);
            K1 = Loki97RoundFunction.Apply(K4, K3);
        }

        ulong[] S = new ulong[3 * Rounds];

        unchecked
        {
            for (int i = 1; i <= S.Length; i++)
            {
                ulong g = Loki97RoundFunction.Apply(K1 + K3 + Delta * (ulong)i, K2);

                ulong subkey = K4 ^ g;

                S[i - 1] = subkey;

                (K4, K3, K2, K1) = (K3, K2, K1, subkey);
            }
        }

        return S;
    }
}