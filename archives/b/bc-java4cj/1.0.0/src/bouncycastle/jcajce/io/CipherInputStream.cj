// CipherInputStream.cj — 自动翻译
// 源: org.bouncycastle.jcajce.io.CipherInputStream
// 模块: bouncycastle::jcajce::io

use bouncycastle::crypto::io::InvalidCipherTextIOException
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use std::io
use std::security

class CipherInputStream {

    public func nextChunk(): Int64 {
    if (finalized) {
        return -1
    }
    nextChunkCalled = true
    bufOff = 0
    maxBuf = 0
    // Keep reading until EOF or cipher processing produces data
    uces data        while (maxBuf == 0)        {
            int read = in.read(inputBuffer);
            if (read == -1)
            {
                buf = finaliseCipher();
                if ((buf == null) || (buf.size == 0))
                {
                    return -1;
                }
                maxBuf = buf.size;
                return maxBuf;
            }

            buf = cipher.update(inputBuffer, 0, read);
            if (buf != null)
            {
                maxBuf = buf.size;
            }
        }
    return maxBuf
    }

    public func finaliseCipher(): Array<Int8> {
    try        {
            // for an AEAD cipher with 0 encrypted Data nextChunk may not have been
            // called - we still need to read the MAC though!
            if (!nextChunkCalled)
            {
                nextChunk();
            }
            if (!finalized)
            {
                finalized = true;
                return cipher.doFinal();
            }
            return null;
        }
    catch (GeneralSecurityException e)        {
            throw new InvalidCipherTextIOException("Error finalising cipher", e);
        }
    }

    public func read(): Int64 {
    if (bufOff >= maxBuf)        {
            if (nextChunk() < 0) {
        return -1;
            }
    }
    return buf[bufOff++] & 0xff
    }

    public func skip(n: Int64): Int64 {
    if (n <= 0) {
        return 0
    }
    let skip: Int64 = min(n, available()).toInt64()
    bufOff += skip
    return skip
    }

    public func available(): Int64 {
    return maxBuf - bufOff
    }

    public func close() {
    try        {
            in.close();
        }
    finally        {
            if (!finalized)
            {
                // Reset the cipher, discarding any data buffered in it
                // Errors in cipher finalisation trump I/O error closing input
                finaliseCipher();
            }
        }
    maxBuf = bufOff = 0
    }

    public func mark(readlimit: Int64) {
    }

    public func reset() {
    }

    public func markSupported(): Bool {
    return false
    }

}