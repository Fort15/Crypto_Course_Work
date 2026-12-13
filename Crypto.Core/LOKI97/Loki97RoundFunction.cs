namespace Crypto.Core.LOKI97;

public static class Loki97RoundFunction
{
    private static ulong KP(ulong a, ulong b)
    {
        uint left = (uint)(a >> 32);
        uint right = (uint)(a & 0xFFFFFFFFUL);

        uint key = (uint)(b & 0xFFFFFFFFUL);

        uint newLeft = (left & ~key) | (right & key);
        uint newRight = (right & ~key) | (left & key);

        return ((ulong)newLeft << 32) | newRight;
    }

    private static int[] E(ulong a)
    {
        return new int[]
        {
            (int)(a & 0x1FFFUL),
            (int)((a >> 8) & 0x7FFUL),
            (int)((a >> 16) & 0x1FFFUL),
            (int)((a >> 24) & 0x7FFUL),
            (int)((a >> 32) & 0x7FFUL),
            (int)((a >> 40) & 0x1FFFUL),
            (int)((a >> 48) & 0x7FFUL),
            (int)(((a & 0x1FUL) << 8) | (a >> 56))
        };
    }

    private static ulong Sa(int[] groups)
    {
        ulong result = 0;

        for (int i = 0; i < 8; i++)
        {
            bool useS1 = i == 0 || i == 2 || i == 5 || i == 7;

            byte value = useS1 ? Loki97SBoxes.SubstituteS1(groups[i]) : Loki97SBoxes.SubstituteS2(groups[i]);

            result |= (ulong)value << (8 * i);
        }

        return result;
    }

    private static ulong P(ulong a)
    {
        ulong result = 0;

        for (int i = 0; i < 64; i++)
        {
            ulong bit = (a >> i) & 1UL;

            int row = i / 8;
            int column = i % 8;

            int position = 8 * column + 7 - row;
            result |= bit << position;
        }

        return result;
    }

    private static ulong Sb(ulong a, ulong b)
    {
        ulong result = 0;
        int keyOffset = 32;

        for (int i = 0; i < 8; i++)
        {
            bool useS1 = i == 0 || i == 1 || i == 4 || i == 5;

            int keyBits = useS1 ? 5 : 3;

            int data = (int)((a >> (8 * i)) & 0xFFUL);

            int mask = (1 << keyBits) - 1;

            int key = (int)((b >> keyOffset) & (ulong)mask);

            int input = (key << 8) | data;

            byte value = useS1 ? Loki97SBoxes.SubstituteS1(input) : Loki97SBoxes.SubstituteS2(input);

            result |= (ulong)value << (8 * i);

            keyOffset += keyBits;
        }

        return result;
    }

    public static ulong Apply(ulong a, ulong b)
    {
        ulong permuted = KP(a, b);
        int[] expanded = E(permuted);
        ulong substituted = Sa(expanded);
        ulong mixed = P(substituted);

        return Sb(mixed, b);
    }
}