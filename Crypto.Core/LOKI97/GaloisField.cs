namespace Crypto.Core.LOKI97;

public static class GaloisField
{
    public static int Multiply(int a, int b, int modulus, int degree)
    {
        int result = 0;

        for (int i = 0; i < degree;  i++)
        {
            if ((b & 1) != 0) result ^= a;

            a <<= 1;
            b >>= 1;

            if ((a & (1 << degree)) != 0) a ^= modulus;
        }

        return result;
    }

    public static int Cube(int value, int modulus, int degree)
    {
        int squared = Multiply(value, value, modulus, degree);

        return Multiply(squared, value, modulus, degree);
    }
}