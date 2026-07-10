// CipherInputStream.cj — 自动翻译
// 源: org.bouncycastle.crypto.io.CipherInputStream
// 模块: bouncycastle::crypto::io

use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::SkippingCipher
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::modes::AEADBlockCipher
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io

class CipherInputStream {

    public func nextChunk(): Int64 {
    if (finalized) {
        return -1
    }
    bufOff = 0
    maxBuf = 0
    // Keep reading until EOF or cipher processing produces data
    uces data        while (maxBuf == 0)        {
            int read = in.read(inBuf);
            if (read == -1)
            {
                finaliseCipher();
                if (maxBuf == 0)
                {
                    return -1;
                }
                return maxBuf;
            }

            try
            {
                ensureCapacity(read, false);
                if (bufferedBlockCipher != null)
                {
                    maxBuf = bufferedBlockCipher.processBytes(inBuf, 0, read, buf, 0);
                }
                else if (aeadBlockCipher != null)
                {
                    maxBuf = aeadBlockCipher.processBytes(inBuf, 0, read, buf, 0);
                }
                else
                {
                    streamCipher.processBytes(inBuf, 0, read, buf, 0);
                    maxBuf = read;
                }
            }
            catch (Exception e)
            {
                throw new CipherIOException("Error processing stream ", e);
            }
        }
    return maxBuf
    }

    public func finaliseCipher() {
    try        {
            finalized = true;
            ensureCapacity(0, true);
            if (bufferedBlockCipher != null)
            {
                maxBuf = bufferedBlockCipher.doFinal(buf, 0);
            }
            else if (aeadBlockCipher != null)
            {
                maxBuf = aeadBlockCipher.doFinal(buf, 0);
            }
            else
            {
                maxBuf = 0; // a stream cipher
            }
        }
    catch (final InvalidCipherTextException e)        {
            throw new InvalidCipherTextIOException("Error finalising cipher", e);
        }
    catch (Exception e)        {
            throw Exceptions.ioException("Error finalising cipher " + e, e);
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
    if (skippingCipher != null)        {
            int avail = available();
            if (n <= avail)
            {
                bufOff += (int)n;

                return n;
            }

            bufOff = maxBuf;

            long skip = in.skip(n - avail);

            long cSkip = skippingCipher.skip(skip);

            if (skip != cSkip)
            {
                throw new IOException("Unable to skip cipher " + skip + " bytes.") {
        ;
            }

            return skip + avail
    }
    else        {
            int skip = (int)min(n, available());
            bufOff += skip;

            return skip;
        }
    }

    public func available(): Int64 {
    return maxBuf - bufOff
    }

    public func ensureCapacity(updateSize: Int64, finalOutput: Bool) {
    let bufLen: Int64 = updateSize
    if (finalOutput)        {
            if (bufferedBlockCipher != null)
            {
                bufLen = bufferedBlockCipher.getOutputSize(updateSize);
            }
            else if (aeadBlockCipher != null)
            {
                bufLen = aeadBlockCipher.getOutputSize(updateSize) {
        ;
            }
    }
    else        {
            if (bufferedBlockCipher != null)
            {
                bufLen = bufferedBlockCipher.getUpdateOutputSize(updateSize);
            }
            else if (aeadBlockCipher != null)
            {
                bufLen = aeadBlockCipher.getUpdateOutputSize(updateSize);
            }
        }
    if ((buf == null) || (buf.size < bufLen)) {
        buf = new byte[bufLen]
    }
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
    markBufOff = 0
    markPosition = 0
    if (markBuf != null)        {
            markBuf.fill((byte)0) {
        ;
            markBuf = null
    }
    if (buf != null)        {
            buf.fill((byte)0) {
        ;
            buf = null
    }
    inBuf.fill((byte)0)
    }

    public func mark(readlimit: Int64) {
    in.mark(readlimit)
    if (skippingCipher != null)        {
            markPosition = skippingCipher.getPosition() {
    }
    if (buf != null)        {
            markBuf = new byte[buf.size];
            System.arraycopy(buf, 0, markBuf, 0, buf.size) {
    }
    markBufOff = bufOff
    }

    public func reset() {
    if (skippingCipher == null)        {
            throw new IOException("cipher must implement SkippingCipher to be used with reset()") {
    }
    in.reset()
    skippingCipher.seekTo(markPosition)
    if (markBuf != null) {
        buf = markBuf
    }
    bufOff = markBufOff
    }

    public func markSupported(): Bool {
    if (skippingCipher != null)        {
            return in.markSupported() {
    }
    return false
    }

}