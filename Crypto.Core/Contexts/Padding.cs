namespace Crypto.Core.Contexts;

public static class Padding
{
    public static byte[] Add(byte[] data, int blockSize, PaddingMode mode)
    {
        if (data == null) throw new ArgumentNullException(nameof(data));
        if (blockSize <= 0 || blockSize > 255) throw new ArgumentOutOfRangeException(nameof(blockSize));

        int padLen = blockSize - (data.Length % blockSize);

        if (mode == PaddingMode.Zeros && padLen == blockSize)
            return (byte[])data.Clone();

        byte[] result = new byte[data.Length + padLen];
        Buffer.BlockCopy(data, 0, result, 0, data.Length);

        switch (mode)
        {
            case PaddingMode.Zeros:
                break;

            case PaddingMode.PKCS7:
                for (int i = 0; i < padLen; i++)
                    result[data.Length + i] = (byte)padLen;
                break;

            case PaddingMode.ANSIX923:
                result[result.Length - 1] = (byte)padLen;
                break;

            case PaddingMode.ISO10126:
                System.Security.Cryptography.RandomNumberGenerator.Fill(result.AsSpan(data.Length, padLen - 1));
                result[result.Length - 1] = (byte)padLen;
                break;

            default:
                throw new ArgumentOutOfRangeException($"Неизвестный режим набивки");
        }

        return result;
    }

    public static byte[] Remove(byte[] data, int blockSize, PaddingMode mode)
    {
        if (data == null)
            throw new ArgumentNullException(nameof(data));

        if (blockSize <= 0 || blockSize > 255)
            throw new ArgumentOutOfRangeException(nameof(blockSize));

        if (data.Length % blockSize != 0)
            throw new ArgumentException("Некорректная длина данных");

        if (data.Length == 0)
        {
            if (mode == PaddingMode.Zeros)
                return Array.Empty<byte>();

            throw new ArgumentException("Данные пусты");
        }


        switch (mode)
        {
            case PaddingMode.Zeros:
                return RemoveZeros(data);

            case PaddingMode.PKCS7:
            case PaddingMode.ANSIX923:
            case PaddingMode.ISO10126:
                return RemoveByLastByte(data, blockSize, mode);

            default:
                throw new ArgumentOutOfRangeException($"Неизвестный режим набивки");
        }
    }

    private static byte[] RemoveZeros(byte[] data)
    {
        int end = data.Length;
        while (end > 0 && data[end - 1] == 0) end--;
        return data[..end];
    }

    private static byte[] RemoveByLastByte(byte[] data, int blockSize, PaddingMode mode)
    {
        int padLen = data[data.Length - 1];

        if (padLen < 1 || padLen > blockSize || padLen > data.Length)
        {
            throw new ArgumentException("Некорректная длина набивки");
        }

        int start = data.Length - padLen;

        if (mode == PaddingMode.PKCS7)
        {
            for (int i = start; i < data.Length; i++)
            {
                if (data[i] != padLen)
                    throw new ArgumentException("Некорректная набивка PKCS7");
            }
        }

        if (mode == PaddingMode.ANSIX923)
        {
            for (int i = start; i < data.Length - 1; i++)
            {
                if (data[i] != 0)
                    throw new ArgumentException("Некорректная набивка ANSI X.923");
            }
        }

        return data[..start];
    }
}