// PaddedBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.PaddedBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DefaultBufferedBlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::OutputLengthException

class that {

    public func getOutputSize(len: Int64): Int64 {
    let total: Int64 = len + bufOff
    let leftOver: Int64 = total % buf.size
    if (leftOver == 0)        {
            if (forEncryption) {
        return total + buf.size;
            }

            return total
    }
    return total - leftOver + buf.size
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    let total: Int64 = len + bufOff
    let leftOver: Int64 = total % buf.size
    if (leftOver == 0) {
        return total - buf.size
    }
    return total - leftOver
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    let resultLen: Int64 = 0
    if (bufOff == buf.size)        {
            resultLen = cipher.processBlock(buf, 0, out, outOff) {
        ;
            bufOff = 0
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

            resultLen += cipher.processBlock(buf, 0, out, outOff);

            bufOff = 0;
            len -= gapLen;
            inOff += gapLen;

            while (len > buf.size)
            {
                resultLen += cipher.processBlock(in, inOff, out, outOff + resultLen) {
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
    let blockSize: Int64 = cipher.getBlockSize()
    let resultLen: Int64 = 0
    if (forEncryption)        {
            if (bufOff == blockSize)
            {
                if ((outOff + 2 * blockSize) > out.size)
                {
                    throw new OutputLengthException("output buffer too short");
                }

                resultLen = cipher.processBlock(buf, 0, out, outOff);
                bufOff = 0;
            }

            //
            // add PKCS7 padding
            //
            byte code = (byte)(blockSize - bufOff);

            while (bufOff < blockSize)
            {
                buf[bufOff] = code;
                bufOff++;
            }

            resultLen += cipher.processBlock(buf, 0, out, outOff + resultLen) {
    }
    else        {
            if (bufOff == blockSize)
            {
                resultLen = cipher.processBlock(buf, 0, buf, 0);
                bufOff = 0;
            }
            else
            {
                throw new DataLengthException("last block incomplete in decryption");
            }

            //
            // remove PKCS7 padding
            //
            int count = buf[blockSize - 1] & 0xff;

            if (count > blockSize)
            {
                throw new InvalidCipherTextException("pad block corrupted");
            }

            resultLen -= count;

            Array::copyOf(buf,  resultLen);
        }
    reset()
    return resultLen
    }

}