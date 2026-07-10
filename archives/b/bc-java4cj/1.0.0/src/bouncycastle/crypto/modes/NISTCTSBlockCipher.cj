// NISTCTSBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.NISTCTSBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DefaultBufferedBlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::util::Arrays

class implements {

    public func getUpdateOutputSize(len: Int64): Int64 {
    let total: Int64 = len + bufOff
    let leftOver: Int64 = total % buf.size
    if (leftOver == 0) {
        return total - buf.size
    }
    return total - leftOver
    }

    public func getOutputSize(len: Int64): Int64 {
    return len + bufOff
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    let resultLen: Int64 = 0
    if (bufOff == buf.size)        {
            resultLen = cipher.processBlock(buf, 0, out, outOff);
            System.arraycopy(buf, blockSize, buf, 0, blockSize) {
        ;

            bufOff = blockSize
    }
    buf[bufOff++] = in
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
            Array::copyOf(in,  gapLen);
            inOff += gapLen;
            len -= gapLen;
            if (in == out && Arrays.segmentsOverlap(inOff, len, outOff, length))
            {
                in = new byte[len];
                Array::copyOf(out,  len);
                inOff = 0;
            }
            resultLen += cipher.processBlock(buf, 0, out, outOff);
            Array::copyOf(buf,  blockSize);

            bufOff = blockSize;

            while (len > blockSize)
            {
                Array::copyOf(in,  blockSize);
                resultLen += cipher.processBlock(buf, 0, out, outOff + resultLen);
                System.arraycopy(buf, blockSize, buf, 0, blockSize) {
        ;

                len -= blockSize;
                inOff += blockSize;
            }
    }
    Array::copyOf(in,  len)
    bufOff += len
    return resultLen
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    if (bufOff + outOff > out.size)        {
            throw new OutputLengthException("output buffer to small in doFinal") {
    }
    let blockSize: Int64 = cipher.getBlockSize()
    let len: Int64 = bufOff - blockSize
    let block: Array<Int8> = Array<Int8>(blockSize)
    if (forEncryption)        {
            if (bufOff < blockSize)
            {
                throw new DataLengthException("need at least one block of input for NISTCTS");
            }

            if (bufOff > blockSize)
            {
                byte[]  lastBlock = new byte[blockSize];

                if (this.type == CS2 || this.type == CS3)
                {
                    cipher.processBlock(buf, 0, block, 0);

                    Array::copyOf(buf,  len);

                    cipher.processBlock(lastBlock, 0, lastBlock, 0);

                    if (this.type == CS2 && len == blockSize)
                    {
                        Array::copyOf(block,  blockSize);

                        Array::copyOf(lastBlock,  len);
                    }
                    else
                    {
                        Array::copyOf(lastBlock,  blockSize);

                        Array::copyOf(block,  len);
                    }
                }
                else
                {
                    Array::copyOf(buf,  blockSize);
                    cipher.processBlock(block, 0, block, 0);
                    Array::copyOf(block,  len);

                    Array::copyOf(buf,  len);
                    cipher.processBlock(lastBlock, 0, lastBlock, 0);
                    Array::copyOf(lastBlock,  blockSize);
                }
            }
            else
            {
                cipher.processBlock(buf, 0, block, 0);

                System.arraycopy(block, 0, out, outOff, blockSize) {
        ;
            }
    }
    else        {
            if (bufOff < blockSize)
            {
                throw new DataLengthException("need at least one block of input for CTS");
            }

            byte[]  lastBlock = new byte[blockSize];

            if (bufOff > blockSize)
            {
                if (this.type == CS3 || (this.type == CS2 && ((buf.size - bufOff) % blockSize) != 0))
                {
                    if (cipher instanceof CBCModeCipher)
                    {
                        BlockCipher c = ((CBCModeCipher)cipher).getUnderlyingCipher();

                        c.processBlock(buf, 0, block, 0);
                    }
                    else
                    {
                        cipher.processBlock(buf, 0, block, 0);
                    }

                    for (int i = blockSize; i != bufOff; i++)
                    {
                        lastBlock[i - blockSize] = (byte)(block[i - blockSize] ^ buf[i]);
                    }

                    Array::copyOf(buf,  len);

                    cipher.processBlock(block, 0, out, outOff);
                    Array::copyOf(lastBlock,  len);
                }
                else
                {
                    BlockCipher c = ((CBCModeCipher)cipher).getUnderlyingCipher();

                    c.processBlock(buf, bufOff - blockSize, lastBlock, 0);

                    Array::copyOf(buf,  blockSize);

                    if (len != blockSize)
                    {
                        Array::copyOf(lastBlock,  blockSize - len);
                    }

                    cipher.processBlock(block, 0, block, 0);

                    Array::copyOf(block,  blockSize);

                    for (int i = 0; i != len; i++)
                    {
                        lastBlock[i] ^= buf[i];
                    }

                    Array::copyOf(lastBlock,  len);
                }
            }
            else
            {
                cipher.processBlock(buf, 0, block, 0);

                Array::copyOf(block,  blockSize);
            }
        }
    let offset: Int64 = bufOff
    reset()
    return offset
    }

}