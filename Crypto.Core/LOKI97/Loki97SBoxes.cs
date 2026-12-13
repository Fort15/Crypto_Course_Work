namespace Crypto.Core.LOKI97;

public static class Loki97SBoxes
{
    private const int S1Degree = 13;
    private const int S2Degree = 11;

    private const int S1Modulus = 0x2911;
    private const int S2Modulus = 0xAA7;

    private static readonly byte[] S1 = BuildSBox(S1Degree, S1Modulus);
    private static readonly byte[] S2 = BuildSBox(S2Degree, S2Modulus);

    private static byte[] BuildSBox(int degree, int modulus)
    {
        int size = 1 << degree;
        int mask = size - 1;

        byte[] result = new byte[size];

        for (int i = 0; i < size; i++)
        {
            int inverted = i ^ mask;

            int cubed = GaloisField.Cube(inverted, modulus, degree);

            result[i] = (byte)(cubed & 0xFF);
        }

        return result;
    }

    public static byte SubstituteS1(int value) => S1[value];
    public static byte SubstituteS2(int value) => S2[value];
}