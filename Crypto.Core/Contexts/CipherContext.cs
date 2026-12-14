using System.Threading.Tasks;
using Crypto.Core.Interfaces;
using Crypto.Core.Utils;

namespace Crypto.Core.Contexts;

public class CipherContext
{
    private readonly ISymmetricCipher _cipher;
    private readonly CipherMode _mode;
    private readonly PaddingMode _padding;
    private readonly byte[]? _iv;
    private byte[]? _state;
    private byte[]? _statePrevPlain;
    private long _blocksProcessed;

    public CipherContext(ISymmetricCipher cipher, byte[] key, CipherMode mode, PaddingMode padding, byte[]? iv = null)
    {
        _cipher = cipher ?? throw new ArgumentNullException(nameof(cipher));
        if (key == null) throw new ArgumentNullException(nameof(key));
        if (!Enum.IsDefined(mode)) throw new ArgumentOutOfRangeException(nameof(mode));
        if (!Enum.IsDefined(padding)) throw new ArgumentOutOfRangeException(nameof(padding));
        if (RequiresIv(mode) && iv == null) throw new ArgumentException($"{mode} требует IV");
        if (iv != null && iv.Length != _cipher.BlockSize) throw new ArgumentException("Некорректная длина IV");

        _mode = mode;
        _padding = padding;
        _iv = (byte[]?)iv?.Clone();

        _cipher.SetKey(key);
    }

    private static bool RequiresIv(CipherMode mode) => mode != CipherMode.ECB;
    private void ResetState()
    {
        _state = (byte[]?)_iv?.Clone();
        _statePrevPlain = _iv != null ? new byte[_cipher.BlockSize] : null;
        _blocksProcessed = 0;
    }

    public void Encrypt(byte[] data, out byte[] result)
    {
        if (data == null) throw new ArgumentNullException(nameof(data));
        ResetState();

        byte[] padded = Padding.Add(data, _cipher.BlockSize, _padding);

        result = _mode switch
        {
            CipherMode.ECB => EncryptEcb(padded),
            CipherMode.CBC => EncryptCbc(padded),
            CipherMode.PCBC => EncryptPcbc(padded),
            CipherMode.CFB => EncryptCfb(padded),
            CipherMode.OFB => EncryptOfb(padded),
            CipherMode.CTR => EncryptCtr(padded),
            CipherMode.RandomDelta => EncryptRd(padded),
            _ => throw new NotSupportedException()
        };
    }

    public void Decrypt(byte[] data, out byte[] result, long? originalLength = null)
    {
        if (data == null)
            throw new ArgumentNullException(nameof(data));

        if (originalLength.HasValue)
        {
            using var input = new MemoryStream(data);
            using var output = new MemoryStream();

            Decrypt(input, output, originalLength);

            result = output.ToArray();
            return;
        }

        if (data.Length % _cipher.BlockSize != 0)
            throw new ArgumentException($"Длина данных {data.Length} не кратна размеру блока {_cipher.BlockSize}");

        ResetState();

        byte[] decrypted = DecryptChunk(data);

        result = Padding.Remove(decrypted, _cipher.BlockSize, _padding);
    }

    public void Encrypt(string inputPath, string outputPath)
    {
        using var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read);
        using var output = new FileStream(outputPath, FileMode.Create, FileAccess.Write);
        Encrypt(input, output);
    }

    private byte[] EncryptChunk(byte[] data)
    {
        return _mode switch
        {
            CipherMode.ECB => EncryptEcb(data),
            CipherMode.CBC => EncryptCbc(data),
            CipherMode.PCBC => EncryptPcbc(data),
            CipherMode.CFB => EncryptCfb(data),
            CipherMode.OFB => EncryptOfb(data),
            CipherMode.CTR => EncryptCtr(data),
            CipherMode.RandomDelta => EncryptRd(data),
            _ => throw new NotSupportedException()
        };
    }

    public void Decrypt(string inputPath, string outputPath, long? originalLength = null)
    {
        using var input = new FileStream(
            inputPath,
            FileMode.Open,
            FileAccess.Read);

        using var output = new FileStream(
            outputPath,
            FileMode.Create,
            FileAccess.Write);

        Decrypt(input, output, originalLength);
    }

    private byte[] DecryptChunk(byte[] data)
    {
        return _mode switch
        {
            CipherMode.ECB => DecryptEcb(data),
            CipherMode.CBC => DecryptCbc(data),
            CipherMode.PCBC => DecryptPcbc(data),
            CipherMode.CFB => DecryptCfb(data),
            CipherMode.OFB => DecryptOfb(data),
            CipherMode.CTR => DecryptCtr(data),
            CipherMode.RandomDelta => DecryptRd(data),
            _ => throw new NotSupportedException()
        };
    }

    private byte[] EncryptEcb(byte[] padded)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = padded.Length / blockSize;
        byte[] result = new byte[padded.Length];

        Parallel.For(0, blockCount, i =>
        {
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(padded, i * blockSize, block, 0, blockSize);
            byte[] encrypted = _cipher.Encrypt(block);
            Buffer.BlockCopy(encrypted, 0, result, i * blockSize, blockSize);
        });

        return result;
    }

    private byte[] EncryptCbc(byte[] padded)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = padded.Length / blockSize;
        byte[] result = new byte[padded.Length];

        byte[] prev = _state ?? _iv!;

        for (int i = 0; i < blockCount; i++)
        {
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(padded, i * blockSize, block, 0, blockSize);

            byte[] xored = ByteUtils.Xor(block, prev);

            byte[] encrypted = _cipher.Encrypt(xored);
            Buffer.BlockCopy(encrypted, 0, result, i * blockSize, blockSize);

            prev = encrypted;
        }

        _state = prev;
        return result;
    }

    private byte[] EncryptPcbc(byte[] padded)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = padded.Length / blockSize;
        byte[] result = new byte[padded.Length];

        byte[] prevCipher = _state ?? _iv!;
        byte[] prevMsg = _statePrevPlain ?? new byte[blockSize];

        for (int i = 0; i < blockCount; i++)
        {
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(padded, i * blockSize, block, 0, blockSize);

            byte[] tmp = ByteUtils.Xor(block, prevCipher);
            byte[] xored = ByteUtils.Xor(tmp, prevMsg);

            byte[] encrypted = _cipher.Encrypt(xored);
            Buffer.BlockCopy(encrypted, 0, result, i * blockSize, blockSize);

            prevCipher = encrypted;
            prevMsg = block;
        }

        _state = prevCipher;
        _statePrevPlain = prevMsg;
        return result;
    }

    private byte[] EncryptCfb(byte[] padded)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = padded.Length / blockSize;
        byte[] result = new byte[padded.Length];

        byte[] prevCipher = _state ?? _iv!;

        for (int i = 0; i < blockCount; i++)
        {
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(padded, i * blockSize, block, 0, blockSize);

            byte[] encrypted1 = _cipher.Encrypt(prevCipher);
            byte[] encrypted = ByteUtils.Xor(encrypted1, block);
            Buffer.BlockCopy(encrypted, 0, result, i * blockSize, blockSize);

            prevCipher = encrypted;
        }

        _state = prevCipher;
        return result;
    }

    private byte[] EncryptOfb(byte[] padded)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = padded.Length / blockSize;
        byte[] result = new byte[padded.Length];

        byte[] prevCipher = _state ?? _iv!;

        for (int i = 0; i < blockCount; i++)
        {
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(padded, i * blockSize, block, 0, blockSize);

            byte[] encrypted1 = _cipher.Encrypt(prevCipher);
            byte[] encrypted = ByteUtils.Xor(encrypted1, block);
            Buffer.BlockCopy(encrypted, 0, result, i * blockSize, blockSize);

            prevCipher = encrypted1;
        }

        _state = prevCipher;
        return result;
    }

    private byte[] EncryptCtr(byte[] padded)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = padded.Length / blockSize;
        byte[] result = new byte[padded.Length];

        byte[] iv = (byte[])_iv!.Clone();
        byte[] delta = new byte[blockSize];
        delta[blockSize - 1] = 1;

        Parallel.For(0, blockCount, i =>
        {
            byte[] counter = ComputeCounter(iv, delta, _blocksProcessed + i);
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(padded, i * blockSize, block, 0, blockSize);

            byte[] keystream = _cipher.Encrypt(counter);
            byte[] encrypted = ByteUtils.Xor(block, keystream);
            Buffer.BlockCopy(encrypted, 0, result, i * blockSize, blockSize);
        });

        _blocksProcessed += blockCount;
        return result;
    }

    private byte[] EncryptRd(byte[] padded)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = padded.Length / blockSize;
        int halfSize = blockSize / 2;
        byte[] result = new byte[padded.Length];

        byte[] iv = (byte[])_iv!.Clone();
        byte[] delta = new byte[halfSize];
        Buffer.BlockCopy(_iv!, blockSize - halfSize, delta, 0, halfSize);

        Parallel.For(0, blockCount, i =>
        {
            byte[] counter = ComputeCounter(iv, delta, _blocksProcessed + i);
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(padded, i * blockSize, block, 0, blockSize);

            byte[] keystream = _cipher.Encrypt(counter);
            byte[] encrypted = ByteUtils.Xor(block, keystream);
            Buffer.BlockCopy(encrypted, 0, result, i * blockSize, blockSize);
        });

        _blocksProcessed += blockCount;
        return result;
    }

    private static byte[] ComputeCounter(byte[] iv, byte[] delta, long index)
    {
        byte[] counter = (byte[])iv.Clone();
        if (index == 0) return counter;

        int deltaLen = delta.Length;
        int offset = counter.Length - deltaLen;

        UInt128 carry = 0;
        for (int j = deltaLen - 1; j >= 0; j--)
        {
            UInt128 prod =  (UInt128)delta[j] * (ulong)index + carry + counter[offset + j];
            counter[offset + j] = (byte)(prod & 0xFF);
            carry = prod >> 8;
        }

        for (int j = offset - 1; j >= 0 && carry > 0; j--)
        {
            UInt128 prod = carry + counter[j];
            counter[j] = (byte)(prod & 0xFF);
            carry = prod >> 8;
        }

        return counter;
    }

    private byte[] DecryptEcb(byte[] data)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = data.Length / blockSize;
        byte[] result = new byte[data.Length];

        Parallel.For(0, blockCount, i =>
        {
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(data, i * blockSize, block, 0, blockSize);

            byte[] decrypted = _cipher.Decrypt(block);
            Buffer.BlockCopy(decrypted, 0, result, i * blockSize, blockSize);
        });

        return result;
    }

    private byte[] DecryptCbc(byte[] data)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = data.Length / blockSize;
        byte[] result = new byte[data.Length];

        byte[] iv = _state ?? _iv!;

        Parallel.For(0, blockCount, i =>
        {
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(data, i * blockSize, block, 0, blockSize);

            byte[] prev = new byte[blockSize];
            if (i == 0) Buffer.BlockCopy(iv, 0, prev, 0, blockSize);
            else Buffer.BlockCopy(data, (i - 1) * blockSize, prev, 0, blockSize);

            byte[] decrypted = _cipher.Decrypt(block);
            byte[] msg = ByteUtils.Xor(decrypted, prev);
            Buffer.BlockCopy(msg, 0, result, i * blockSize, blockSize);
        });

        if (blockCount > 0) _state = data[(data.Length - blockSize)..];
        return result;
    }

    private byte[] DecryptPcbc(byte[] data)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = data.Length / blockSize;
        byte[] result = new byte[data.Length];

        byte[] prevCipher = _state ?? _iv!;
        byte[] prevMsg = _statePrevPlain ?? new byte[blockSize];

        for (int i = 0; i < blockCount; i++)
        {
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(data, i * blockSize, block, 0, blockSize);

            byte[] decrypted = _cipher.Decrypt(block);

            byte[] tmp = ByteUtils.Xor(decrypted, prevMsg);
            byte[] msg = ByteUtils.Xor(tmp, prevCipher);

            Buffer.BlockCopy(msg, 0, result, i * blockSize, blockSize);

            prevCipher = block;
            prevMsg = msg;
        }

        _state = prevCipher;
        _statePrevPlain = prevMsg;
        return result;
    }

    private byte[] DecryptCfb(byte[] data)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = data.Length / blockSize;
        byte[] result = new byte[data.Length];

        byte[] iv = _state ?? _iv!;

        Parallel.For(0, blockCount, i =>
        {
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(data, i * blockSize, block, 0, blockSize);

            byte[] prev = new byte[blockSize];
            if (i == 0) Buffer.BlockCopy(iv, 0, prev, 0, blockSize);
            else Buffer.BlockCopy(data, (i - 1) * blockSize, prev, 0, blockSize);

            byte[] keystream = _cipher.Encrypt(prev);
            byte[] msg = ByteUtils.Xor(block, keystream);
            Buffer.BlockCopy(msg, 0, result, i * blockSize, blockSize);
        });

        if (blockCount > 0) _state = data[(data.Length - blockSize)..];
        return result;
    }

    private byte[] DecryptOfb(byte[] data)
    {
        int blockSize = _cipher.BlockSize;
        int blockCount = data.Length / blockSize;
        byte[] result = new byte[data.Length];

        byte[] prevCipher = _state ?? _iv!;

        for (int i = 0; i < blockCount; i++)
        {
            byte[] block = new byte[blockSize];
            Buffer.BlockCopy(data, i * blockSize, block, 0, blockSize);

            byte[] encrypted = _cipher.Encrypt(prevCipher);
            byte[] msg = ByteUtils.Xor(block, encrypted);
            Buffer.BlockCopy(msg, 0, result, i * blockSize, blockSize);

            prevCipher = encrypted;
        }

        _state = prevCipher;
        return result;
    }

    private byte[] DecryptCtr(byte[] data) => EncryptCtr(data);

    private byte[] DecryptRd(byte[] data) => EncryptRd(data);



    public Task<byte[]> EncryptAsync(byte[] data)
    {
        return Task.Run(() =>
        {
            Encrypt(data, out byte[] result);
            return result;
        });
    }

    public Task<byte[]> DecryptAsync(byte[] data, long? originalLength = null)
    {
        return Task.Run(() =>
        {
            Decrypt(data, out byte[] result, originalLength);
            return result;
        });
    }

    public Task EncryptAsync(string inputPath, string outputPath)
    {
        return Task.Run(() => Encrypt(inputPath, outputPath));
    }

    public Task DecryptAsync(string inputPath, string outputPath, long? originalLength = null)
    {
        return Task.Run(() => Decrypt(inputPath, outputPath, originalLength));
    }


    public void Encrypt(Stream input, Stream output)
    {
        int blockSize = _cipher.BlockSize;
        int bufferSize = blockSize * 4096;

        ResetState();

        long remaining = input.Length - input.Position;

        do
        {
            int count = (int)Math.Min(bufferSize, remaining);
            byte[] chunk = new byte[count];
            input.ReadExactly(chunk);
            remaining -= count;

            if (remaining == 0)
            {
                chunk = Padding.Add(chunk, blockSize, _padding);
            }

            byte[] encrypted = EncryptChunk(chunk);

            output.Write(encrypted);

        } while (remaining > 0);
    }

    public void Decrypt(Stream input, Stream output, long? originalLength = null)
    {
        int blockSize = _cipher.BlockSize;
        int bufferSize = blockSize * 4096;

        ResetState();

        long fileLength = input.Length - input.Position;
        long remaining = fileLength;

        if (fileLength % blockSize != 0)
            throw new InvalidDataException("Invalid ciphertext length.");

        if (fileLength == 0 && _padding != PaddingMode.Zeros)
            throw new InvalidDataException("Ciphertext is empty.");

        if (originalLength.HasValue)
        {
            long length = originalLength.Value;

            if (length < 0 || length > fileLength)
                throw new InvalidDataException("Invalid original length.");

            long padLen = blockSize - length % blockSize;

            if (_padding == PaddingMode.Zeros && padLen == blockSize)
                padLen = 0;

            if (fileLength - length != padLen)
                throw new InvalidDataException("Invalid file length.");
        }

        while (remaining > 0)
        {
            int count = (int)Math.Min(bufferSize, remaining);
            byte[] chunk = new byte[count];
            input.ReadExactly(chunk);
            remaining -= count;

            byte[] decrypted = DecryptChunk(chunk);

            if (remaining == 0)
            {
                if (_padding == PaddingMode.Zeros && originalLength.HasValue)
                {
                    long paddingLength = fileLength - originalLength.Value;
                    decrypted = decrypted[..(decrypted.Length - (int)paddingLength)];
                }
                else
                {
                    decrypted = Padding.Remove(decrypted, blockSize, _padding);

                    if (originalLength.HasValue && fileLength - count + decrypted.Length != originalLength.Value)
                        throw new InvalidDataException("Invalid file length.");
                }
            }

            output.Write(decrypted);
        }
    }
}