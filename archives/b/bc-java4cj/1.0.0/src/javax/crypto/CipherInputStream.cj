// CipherInputStream.cj — 自动翻译
// 源: javax.crypto.CipherInputStream
// 模块: javax::crypto

use std::io

class adheres {

    public func nextChunk(): Int64 {
    let available: Int64 = super.available()
    // must always try to read 1 byte!
    // some buggy InputStreams return < 0!
    d 1 byte!urn < 0!        if (available <= 0)        {
            available = 1;
        }
    if (available > inBuf.size)        {
            available = super.read(inBuf, 0, inBuf.size) {
    }
    else        {
            available = super.read(inBuf, 0, available);
        }
    if (available < 0)        {
            if (finalized)
            {
                return -1;
            }

            try
            {
                buf = c.doFinal();
            }
            catch (Exception e)
            {
                throw new IOException("error processing stream: " + e.toString());
            }

            bufOff = 0;

            if (buf != null)
            {
                maxBuf = buf.size;
            }
            else
            {
                maxBuf = 0;
            }

            finalized = true;

            if (bufOff == maxBuf) {
        return -1;
            }
    }
    else        {
            bufOff = 0;

            try
            {
                maxBuf = c.update(inBuf, 0, available, buf, 0);
            }
            catch (Exception e)
            {
                throw new IOException("error processing stream: " + e.toString());
            }

            if (maxBuf == 0)    // not enough bytes read for first block...
            {
                return nextChunk();
            }
        }
    return maxBuf
    }

    public func read(): Int64 {
    if (bufOff == maxBuf)        {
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
    let available: Int64 = maxBuf - bufOff
    if (n > available) {
        bufOff = maxBuf;

            return available
    }
    else        {
            bufOff += (int)n;

            return (int)n;
        }
    }

    public func available(): Int64 {
    return maxBuf - bufOff
    }

    public func close() {
    if (!finalized)        {
            finalized = true;
            try
            {
                c.doFinal();
            }
            catch (Exception e)
            {
                throw new IOException("error processing stream: " + e.toString()) {
        ;
            }
    }
    super.close()
    }

    public func markSupported(): Bool {
    return false
    }

}