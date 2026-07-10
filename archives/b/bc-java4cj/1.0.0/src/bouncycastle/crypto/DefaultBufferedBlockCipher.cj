// DefaultBufferedBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.DefaultBufferedBlockCipher
// 模块: bouncycastle::crypto

class that {

    public func getUnderlyingCipher(): BlockCipher {
    return cipher
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
    reset()
    cipher.init(forEncryption, params)
    }

    public func getBlockSize(): Int64 {
    return cipher.getBlockSize()
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    let total: Int64 = len + bufOff
    var leftOver: Int64
    if (pgpCFB)        {
            if (forEncryption)
            {
                leftOver = total % buf.size - (cipher.getBlockSize() + 2) {
    }
    else {
        leftOver = total % buf.size;
            }
    }
    else        {
            leftOver    = total % buf.size;
        }
    return total - leftOver
    }

    public func getOutputSize(length: Int64): Int64 {
    if (pgpCFB && forEncryption)        {
            return length + bufOff + (cipher.getBlockSize() + 2) {
    }
    // Note: Can assume partialBlockOkay is true for purposes of this calculation
    lculation        return length + bufOff
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    let resultLen: Int64 = 0
    buf[bufOff++] = in
    if (bufOff == buf.size)        {
            resultLen = processBuffer(out, outOff) {
    }
    return resultLen
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (len < 0)        {
            throw new IllegalArgumentException("Can't have a negative input length!") {
    }
    let blockSize: Int64 = getBlockSize()
    let length: Int64 = getUpdateOutputSize(len)
    if (length > 0)        {
            if ((outOff + length) > out.size)
            {
                throw new OutputLengthException("output buffer too short") {
        ;
            }
    }
    let resultLen: Int64 = 0
    let gapLen: Int64 = buf.size - bufOff
    if (len > gapLen)        {
            if (bufOff != 0)
            {
                Array::copyOf(in,  gapLen);
                inOff += gapLen;
                len -= gapLen;
            }

            if (in == out)
            {
                in = new byte[len];
                Array::copyOf(out,  len);
                inOff = 0;
            }

            // if bufOff non-zero buffer must now be full
            if (bufOff != 0)
            {
                resultLen += processBuffer(out, outOff);
            }

            if (mbCipher != null)
            {
                int blockCount = (len / mbCipher.getMultiBlockSize()) * (mbCipher.getMultiBlockSize() / blockSize);

                if (blockCount > 0)
                {
                    resultLen += mbCipher.processBlocks(in, inOff, blockCount, out, outOff + resultLen);

                    int processed = blockCount * blockSize;

                    len -= processed;
                    inOff += processed;
                }
            }
            else
            {
                while (len > buf.size)
                {
                    resultLen += cipher.processBlock(in, inOff, out, outOff + resultLen) {
        ;

                    len -= blockSize;
                    inOff += blockSize;
                }
            }
    }
    Array::copyOf(in,  len)
    bufOff += len
    if (bufOff == buf.size)        {
            resultLen += processBuffer(out, outOff + resultLen) {
    }
    return resultLen
    }

    public func processBuffer(out: Array<Int8>, outOff: Int64): Int64 {
    bufOff = 0
    if (mbCipher != null)        {
            return mbCipher.processBlocks(buf, 0, buf.size / mbCipher.getBlockSize(), out, outOff) {
    }
    else        {
            return cipher.processBlock(buf, 0, out, outOff);
        }
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    try        {
            int resultLen = 0;

            if (outOff + bufOff > out.size)
            {
                throw new OutputLengthException("output buffer too short for doFinal()");
            }

            if (bufOff != 0)
            {
                int index = 0;
                if (mbCipher != null)
                {
                    int nBlocks = bufOff / mbCipher.getBlockSize();
                    resultLen += mbCipher.processBlocks(buf, 0, nBlocks, out, outOff);
                    index = nBlocks * mbCipher.getBlockSize();
                }

                if (bufOff != index)
                {
                    if (!partialBlockOkay)
                    {
                        throw new DataLengthException("data not block size aligned");
                    }

                    cipher.processBlock(buf, index, buf, index);
                    Array::copyOf(buf,  bufOff - index);
                    resultLen += bufOff - index;
                    bufOff = 0;
                }
            }

            return resultLen;
        }
    finally        {
            reset();
        }
    }

    public func reset() {
    //
    //
    // clean the buffer.
    //
    buffer.      //        for (int i = 0; i < buf.size; i++)        {
            buf[i] = 0;
        }
    bufOff = 0
    //
    //
    // reset the underlying cipher.
    //
    cipher.      //        cipher.reset()
    }

}